from __future__ import annotations

import sys
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from agent.runtime import (  # noqa: E402
    AgentKernel,
    RuntimeV3SQLiteStore,
    RuntimeV3ViewModelProjector,
)
from agent.kernel.errors import (  # noqa: E402
    DeadlineExceededError,
    ModelProtocolError,
    ProviderUnavailableError,
)
from agent.kernel.execution_budget import (  # noqa: E402
    ExecutionBudgetLedger,
    ExecutionBudgetLimits,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionKind,
    AgentAction,
    ArtifactRef,
    CapabilityDescriptor,
    EffectClass,
    EvaluatorFeedback,
    EvidenceRef,
    ModelVisibleContext,
    Observation,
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


class RecordingTools:
    def __init__(self, observations: list[Observation]) -> None:
        self.observations = list(observations)
        self.actions: list[AgentAction] = []

    def execute(
        self,
        run_id: str,
        step: int,
        action: AgentAction,
        task: TaskSpec,
    ) -> Observation:
        self.actions.append(action)
        return self.observations.pop(0)


class MemoryCheckpoint:
    def __init__(self) -> None:
        self.values: dict[str, dict[str, Any]] = {}

    def load(self, run_id: str):
        return self.values.get(run_id)

    def save(self, run_id: str, payload) -> None:
        self.values[run_id] = dict(payload)


class ConstantVerifier:
    def __init__(self, status: str, message: str = "") -> None:
        self.status = status
        self.message = message

    def verify(
        self,
        task: TaskSpec,
        action: AgentAction,
        observations: tuple[Observation, ...],
    ) -> VerificationResult:
        return VerificationResult(status=self.status, message=self.message)


class ConstantEvaluator:
    def __init__(self, status: str, message: str = "") -> None:
        self.status = status
        self.message = message

    def submit(
        self,
        task: TaskSpec,
        action: AgentAction,
        observations: tuple[Observation, ...],
    ) -> EvaluatorFeedback:
        return EvaluatorFeedback(status=self.status, message=self.message)


def _task(task_type: str = "ctf") -> TaskSpec:
    return TaskSpec(
        task_id="task-1",
        objective="Recover the flag.",
        task_type=task_type,
    )


def _capabilities() -> tuple[CapabilityDescriptor, ...]:
    return (
        CapabilityDescriptor(
            capability_id="shell.execute",
            domains=("shell",),
            description="Run a bounded command.",
        ),
    )


def test_kernel_runs_tool_observation_then_model_finish() -> None:
    tools = RecordingTools(
        [
            Observation(
                observation_id="obs-1",
                run_id="run-1",
                step=0,
                kind="tool",
                summary="command output",
            ),
            Observation(
                observation_id="obs-2",
                run_id="run-1",
                step=1,
                kind="observation",
                summary="candidate flag extracted",
            ),
        ]
    )
    model = QueueModel(
        [
            AgentAction(
                kind=ActionKind.TOOL,
                tool_id="shell.execute",
                arguments={"command": "cat challenge.txt"},
            ),
            AgentAction(kind=ActionKind.OBSERVATION, observation="likely flag"),
            AgentAction(kind=ActionKind.FINISH, finish_reason="answered"),
        ]
    )

    result = AgentKernel(
        model=model,
        tools=tools,
        capabilities=_capabilities(),
        checkpoint=MemoryCheckpoint(),
        verifier=ConstantVerifier("accepted"),
        max_steps=4,
    ).run(_task("general"), run_id="run-1")

    assert result.status == RunStatus.SUCCEEDED
    assert result.reason == TerminationReason.OBJECTIVE_VERIFIED
    assert len(result.observations) == 2


def test_identical_successful_tool_action_reuses_cached_observation(
    tmp_path: Path,
) -> None:
    class CountingTools:
        def __init__(self) -> None:
            self.executions = 0

        def execute(self, run_id, step, action, task) -> Observation:
            del action, task
            self.executions += 1
            return Observation(
                observation_id=f"obs-count-{self.executions}",
                run_id=run_id,
                step=step,
                kind="tool",
                status="ok",
                summary="stable output",
                payload={"output_excerpt": "stable output"},
            )

    tools = CountingTools()
    repeated = AgentAction(
        kind=ActionKind.TOOL,
        tool_id="shell.execute",
        arguments={"command": "echo stable"},
    )
    store = RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3")
    result = AgentKernel(
        model=QueueModel(
            [
                repeated,
                repeated,
                AgentAction(kind=ActionKind.FINISH, finish_reason="done"),
            ]
        ),
        tools=tools,
        capabilities=_capabilities(),
        verifier=ConstantVerifier("accepted"),
        event_store=store,
        max_steps=4,
    ).run(_task("general"), run_id="run-dedupe")
    view = RuntimeV3ViewModelProjector().project("run-dedupe", store)

    assert result.status == RunStatus.SUCCEEDED
    assert tools.executions == 1
    assert sum(1 for item in result.observations if item.kind == "tool") == 2
    assert any(item.payload.get("cache_reused") is True for item in result.observations)
    assert view.summary.duplicate_action_count == 0
    assert sum(
        1
        for event in store.events("run-dedupe")
        if event.event_type == RunEventType.ACTION_REJECTED
    ) == 1
    store.close()


def test_side_effect_invalidates_prior_readonly_reuse_cache() -> None:
    class CountingTools:
        def __init__(self) -> None:
            self.executed: list[tuple[str, int]] = []

        def execute(self, run_id, step, action, task) -> Observation:
            del task
            self.executed.append((action.tool_id, step))
            return Observation(
                observation_id=f"obs-state-{step}",
                run_id=run_id,
                step=step,
                kind="state_check",
                status="ok",
                summary=f"{action.tool_id}-{step}",
                payload={"output_excerpt": f"{action.tool_id}-{step}"},
            )

    capabilities = (
        CapabilityDescriptor(
            capability_id="web.http",
            domains=("web",),
            description="Read target.",
            effect_class=EffectClass.READ_ONLY,
        ),
        CapabilityDescriptor(
            capability_id="web.session.login",
            domains=("web",),
            description="Change session state.",
            effect_class=EffectClass.EXTERNAL_SIDE_EFFECT,
            metadata={"requires_cleanup": False},
        ),
    )
    read = AgentAction(
        kind=ActionKind.TOOL,
        tool_id="web.http",
        arguments={"url": "https://target.test/account"},
    )
    login = AgentAction(
        kind=ActionKind.TOOL,
        tool_id="web.session.login",
        arguments={"url": "https://target.test/login"},
    )
    tools = CountingTools()
    result = AgentKernel(
        model=QueueModel(
            [
                read,
                login,
                read,
                AgentAction(kind=ActionKind.FINISH, finish_reason="done"),
            ]
        ),
        tools=tools,
        capabilities=capabilities,
        verifier=ConstantVerifier("accepted"),
        max_steps=5,
    ).run(_task("general"), run_id="run-epoch")

    assert result.status == RunStatus.SUCCEEDED
    assert tools.executed == [
        ("web.http", 0),
        ("web.session.login", 1),
        ("web.http", 2),
    ]
    assert not any(
        item.payload.get("cache_reused") is True
        for item in result.observations
    )


def test_kernel_projects_prior_actions_and_observations_into_next_context() -> None:
    tools = RecordingTools(
        [
            Observation(
                observation_id="obs-transcript-tool",
                run_id="run-transcript",
                step=0,
                kind="tool",
                summary="command output",
            )
        ]
    )

    class TrajectoryModel:
        phase = 0

        def decide(self, context, capabilities):
            del capabilities
            if self.phase == 0:
                self.phase = 1
                return AgentAction(
                    kind=ActionKind.TOOL,
                    tool_id="shell.execute",
                    arguments={"command": "cat challenge.txt"},
                )
            assert context.history[0]["entry_type"] == "action"
            assert "shell.execute" in context.history[0]["content"]
            assert context.history[1]["entry_type"] == "observation"
            return AgentAction(kind=ActionKind.FINISH, finish_reason="done")

    result = AgentKernel(
        model=TrajectoryModel(),
        tools=tools,
        capabilities=_capabilities(),
        verifier=ConstantVerifier("accepted"),
        max_steps=2,
    ).run(_task("general"), run_id="run-transcript")

    assert result.status == RunStatus.SUCCEEDED


def test_claim_evidence_stops_at_previous_claim_boundary() -> None:
    def evidence(name: str) -> EvidenceRef:
        return EvidenceRef(
            evidence_id=name,
            observation_id=f"obs-{name}",
            target="https://target.test",
            kind="http_response",
            summary=name,
        )

    observations = (
        Observation(
            observation_id="obs-old",
            run_id="run-claim-window",
            step=0,
            kind="http_response",
            evidence_refs=(evidence("old"),),
        ),
        Observation(
            observation_id="obs-boundary",
            run_id="run-claim-window",
            step=1,
            kind="verdict",
        ),
        Observation(
            observation_id="obs-new",
            run_id="run-claim-window",
            step=2,
            kind="http_response",
            evidence_refs=(evidence("new"),),
        ),
    )

    assert AgentKernel._claim_evidence_refs(observations) == ("new",)


def test_claim_evidence_window_covers_twenty_observations_across_a_probe_sequence() -> None:
    observations = tuple(
        Observation(
            observation_id=f"obs-window-{index}",
            run_id="run-claim-window-16",
            step=index,
            kind="http_response",
            evidence_refs=(
                EvidenceRef(
                    evidence_id=f"evidence-window-{index}",
                    observation_id=f"obs-window-{index}",
                    target="http://target.test",
                    kind="http_response",
                    summary=f"probe {index}",
                ),
            ),
        )
        for index in range(20)
    )

    refs = AgentKernel._claim_evidence_refs(observations)

    assert len(refs) == 20
    assert refs[0] == "evidence-window-0"
    assert refs[-1] == "evidence-window-19"


def test_rejected_verdict_does_not_close_the_claim_evidence_window() -> None:
    def evidence(name: str) -> EvidenceRef:
        return EvidenceRef(
            evidence_id=name,
            observation_id=f"obs-{name}",
            target="https://target.test",
            kind="http_response",
            summary=name,
        )

    observations = (
        Observation(
            observation_id="obs-old",
            run_id="run-rejected-window",
            step=0,
            kind="http_response",
            evidence_refs=(evidence("old"),),
        ),
        Observation(
            observation_id="obs-rejected-verdict",
            run_id="run-rejected-window",
            step=1,
            kind="verdict",
            status="error",
        ),
        Observation(
            observation_id="obs-new",
            run_id="run-rejected-window",
            step=2,
            kind="http_response",
            evidence_refs=(evidence("new"),),
        ),
    )

    assert AgentKernel._claim_evidence_refs(observations) == ("old", "new")


def test_kernel_reports_deadline_exhaustion_as_its_real_terminal_reason() -> None:
    class DeadlineModel:
        def decide(self, context, capabilities):
            del context, capabilities
            raise DeadlineExceededError("wall clock exhausted")

    result = AgentKernel(
        model=DeadlineModel(),
        tools=RecordingTools([]),
        capabilities=_capabilities(),
        max_steps=2,
    ).run(_task("general"), run_id="run-deadline")

    assert result.status == RunStatus.FAILED
    assert result.reason == TerminationReason.DEADLINE_EXCEEDED


def test_same_content_artifact_can_be_bound_to_multiple_observations(
    tmp_path: Path,
) -> None:
    artifact = ArtifactRef(
        artifact_id="artifact-same-content",
        uri="artifact://same-content",
        sha256="a" * 64,
        media_type="text/plain",
        size=2,
        summary="same content",
    )
    tools = RecordingTools(
        [
            Observation(
                observation_id="obs-artifact-1",
                run_id="run-artifact",
                step=0,
                kind="tool",
                artifact_refs=(artifact,),
                summary="first observation",
            ),
            Observation(
                observation_id="obs-artifact-2",
                run_id="run-artifact",
                step=1,
                kind="tool",
                artifact_refs=(artifact,),
                summary="second observation",
            ),
        ]
    )
    model = QueueModel(
        [
            AgentAction(
                kind=ActionKind.TOOL,
                tool_id="shell.execute",
                arguments={"command": "first"},
            ),
            AgentAction(
                kind=ActionKind.TOOL,
                tool_id="shell.execute",
                arguments={"command": "second"},
            ),
            AgentAction(kind=ActionKind.FINISH, finish_reason="done"),
        ]
    )
    store = RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3")

    result = AgentKernel(
        model=model,
        tools=tools,
        capabilities=_capabilities(),
        checkpoint=MemoryCheckpoint(),
        event_store=store,
        verifier=ConstantVerifier("accepted"),
        max_steps=4,
    ).run(_task("general"), run_id="run-artifact")

    events = [
        event
        for event in store.events("run-artifact")
        if event.event_type == RunEventType.ARTIFACT_CREATED
    ]
    assert result.status == RunStatus.SUCCEEDED
    assert len(events) == 2
    assert len({event.idempotency_key for event in events}) == 2


def test_kernel_stops_only_on_explicit_evaluator_acceptance() -> None:
    model = QueueModel(
        [
            AgentAction(
                kind=ActionKind.SUBMIT_SOLUTION,
                solution="flag{test}",
            )
        ]
    )

    result = AgentKernel(
        model=model,
        tools=RecordingTools([]),
        capabilities=_capabilities(),
        checkpoint=MemoryCheckpoint(),
        evaluator=ConstantEvaluator("accepted", "correct"),
        max_steps=2,
    ).run(_task("ctf"), run_id="run-1")

    assert result.status == RunStatus.SUCCEEDED
    assert result.reason == TerminationReason.EVALUATOR_ACCEPTED
    assert result.answer == "flag{test}"
    assert result.observations[-1].kind == "evaluator"
    assert result.observations[-1].trust_level == "operator"


def test_protocol_failure_usage_is_charged_in_the_durable_summary(
    tmp_path: Path,
) -> None:
    class InvalidModel:
        last_usage = {
            "provider": "fixture-provider",
            "model": "fixture-invalid",
            "prompt_tokens": 20,
            "cached_prompt_tokens": 5,
            "uncached_prompt_tokens": 15,
            "completion_tokens": 3,
            "estimated_cost_usd": 0.002,
        }

        def decide(self, context, capabilities) -> AgentAction:
            del context, capabilities
            raise ModelProtocolError("invalid JSON")

    store = RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3")
    result = AgentKernel(
        model=InvalidModel(),
        tools=RecordingTools([]),
        capabilities=_capabilities(),
        event_store=store,
        max_protocol_failures=1,
        max_steps=2,
    ).run(_task("general"), run_id="run-invalid-usage")
    view = RuntimeV3ViewModelProjector().project("run-invalid-usage", store)

    assert result.status == RunStatus.FAILED
    assert view.summary.model_calls == 1
    assert view.summary.prompt_tokens == 20
    assert view.summary.cached_prompt_tokens == 5
    assert view.summary.estimated_cost_usd == 0.002
    assert view.summary.contract_failure_count == 1


def test_protocol_failure_has_a_dedicated_terminal_reason() -> None:
    class InvalidModel:
        last_usage = {}

        def decide(self, context, capabilities) -> AgentAction:
            del context, capabilities
            raise ModelProtocolError("model action must be a JSON object")

    result = AgentKernel(
        model=InvalidModel(),
        tools=RecordingTools([]),
        capabilities=_capabilities(),
        max_protocol_failures=1,
        max_steps=2,
    ).run(_task("general"), run_id="run-protocol-failure")

    assert result.status == RunStatus.FAILED
    assert result.reason == TerminationReason.MODEL_PROTOCOL_FAILED


def test_persistent_provider_failures_have_a_dedicated_terminal_reason() -> None:
    class OfflineModel:
        last_usage = {}

        def decide(self, context, capabilities) -> AgentAction:
            del context, capabilities
            raise ProviderUnavailableError("provider offline")

    result = AgentKernel(
        model=OfflineModel(),
        tools=RecordingTools([]),
        capabilities=_capabilities(),
        max_protocol_failures=2,
        max_steps=4,
        provider_retry_limit=0,
    ).run(_task("general"), run_id="run-provider-failure")

    assert result.status == RunStatus.FAILED
    assert result.reason == TerminationReason.PROVIDER_FAILED
    assert all(
        item.kind == "provider_error" for item in result.observations
    )


def test_non_retryable_provider_failure_terminates_without_retry() -> None:
    class AuthenticationFailureModel:
        last_usage = {}
        calls = 0

        def decide(self, context, capabilities) -> AgentAction:
            del context, capabilities
            self.calls += 1
            raise ProviderUnavailableError(
                "provider authentication failed",
                retryable=False,
                status_code=401,
                failure_kind="authentication",
                provider_identity="deepseek_official",
                model_identity="deepseek-flash",
            )

    model = AuthenticationFailureModel()
    result = AgentKernel(
        model=model,
        tools=RecordingTools([]),
        capabilities=_capabilities(),
        max_protocol_failures=5,
        max_steps=10,
        provider_retry_limit=2,
    ).run(_task("general"), run_id="run-provider-auth-failure")

    assert model.calls == 1
    assert result.status == RunStatus.FAILED
    assert result.reason == TerminationReason.PROVIDER_FAILED
    assert result.observations[-1].retryable is False
    assert result.observations[-1].payload["provider_failure"]["failure_kind"] == "authentication"


def test_positive_retry_after_terminates_for_campaign_recovery_without_retry() -> None:
    class RateLimitedModel:
        last_usage = {}
        calls = 0

        def decide(self, context, capabilities) -> AgentAction:
            del context, capabilities
            self.calls += 1
            raise ProviderUnavailableError(
                "provider rate limited",
                retryable=True,
                status_code=429,
                retry_after_seconds=19.0,
                failure_kind="rate_limit",
                provider_identity="fixture-provider",
                model_identity="fixture-model",
            )

    model = RateLimitedModel()
    result = AgentKernel(
        model=model,
        tools=RecordingTools([]),
        capabilities=_capabilities(),
        max_protocol_failures=5,
        max_steps=5,
        provider_retry_limit=3,
    ).run(_task("general"), run_id="run-retry-after")

    assert model.calls == 1
    assert result.status == RunStatus.FAILED
    assert result.reason == TerminationReason.PROVIDER_FAILED
    assert result.observations[-1].payload["provider_failure"]["retry_after_seconds"] == 19.0


def test_verifier_provider_failure_uses_provider_failed_terminal() -> None:
    class ProviderFailureVerifier:
        last_usage: dict[str, object] = {}

        def verify(self, task, action, observations) -> VerificationResult:
            del task, action, observations
            raise ProviderUnavailableError(
                "verifier provider unavailable",
                retryable=True,
                status_code=503,
                failure_kind="server",
                provider_identity="fixture-provider",
                model_identity="fixture-verifier",
            )

    result = AgentKernel(
        model=QueueModel(
            [AgentAction(kind=ActionKind.FINISH, finish_reason="done")]
        ),
        tools=RecordingTools([]),
        capabilities=_capabilities(),
        verifier=ProviderFailureVerifier(),
        max_steps=2,
    ).run(_task("general"), run_id="run-verifier-provider-failure")

    assert result.status == RunStatus.FAILED
    assert result.reason == TerminationReason.PROVIDER_FAILED
    assert result.observations[-1].kind == "provider_error"
    assert result.observations[-1].payload["provider_failure"]["status_code"] == 503


def test_kernel_resumes_a_recoverable_terminal_checkpoint(tmp_path: Path) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3")
    task = _task("general")

    class InvalidModel:
        def decide(self, context, capabilities) -> AgentAction:
            del context, capabilities
            raise ModelProtocolError("invalid JSON")

    failed = AgentKernel(
        model=InvalidModel(),
        tools=RecordingTools([]),
        capabilities=_capabilities(),
        event_store=store,
        max_protocol_failures=1,
        max_steps=3,
    ).run(task, run_id="run-resume-protocol")
    assert failed.reason == TerminationReason.MODEL_PROTOCOL_FAILED

    cursor = store.events("run-resume-protocol")[-1].sequence
    store.append_event(
        "run-resume-protocol",
        RunEventType.RUN_RESUMED,
        {
            "event_cursor": cursor,
            "previous_terminal_reason": TerminationReason.MODEL_PROTOCOL_FAILED.value,
            "resume_reason": "JSON parser repaired",
            "max_steps": 3,
        },
        actor="operator",
        idempotency_key=f"operator-resume:run-resume-protocol:{cursor}",
    )
    resumed = AgentKernel(
        model=QueueModel([AgentAction(kind=ActionKind.FINISH, finish_reason="recovered")]),
        tools=RecordingTools([]),
        capabilities=_capabilities(),
        verifier=ConstantVerifier("accepted"),
        event_store=store,
        max_steps=3,
    ).run(task, run_id="run-resume-protocol")

    assert resumed.status == RunStatus.SUCCEEDED
    assert resumed.reason == TerminationReason.OBJECTIVE_VERIFIED
    assert [event.event_type for event in store.events("run-resume-protocol")].count(
        RunEventType.RUN_RESUMED
    ) == 1


def test_kernel_rejects_actions_not_allowed_by_task_spec(tmp_path: Path) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "forbidden-action.sqlite3")
    result = AgentKernel(
        model=QueueModel(
            [
                AgentAction(
                    kind=ActionKind.SUBMIT_SOLUTION,
                    solution='{"flag":"not-allowed"}',
                ),
                AgentAction(kind=ActionKind.FINISH, finish_reason="stop"),
            ]
        ),
        tools=RecordingTools([]),
        capabilities=_capabilities(),
        event_store=store,
        max_steps=2,
    ).run(_task("general"), run_id="run-forbidden-action")

    assert result.observations[0].kind == "model_protocol_error"
    assert "not allowed" in result.observations[0].summary
    assert result.status == RunStatus.PARTIAL
    store.close()


def test_record_observation_does_not_call_the_tool_runtime() -> None:
    tools = RecordingTools([])
    model = QueueModel(
        [
            AgentAction(kind=ActionKind.OBSERVATION, observation="observed fact"),
            AgentAction(kind=ActionKind.FINISH, finish_reason="done"),
        ]
    )

    result = AgentKernel(
        model=model,
        tools=tools,
        capabilities=_capabilities(),
        checkpoint=MemoryCheckpoint(),
        verifier=ConstantVerifier("accepted"),
        max_steps=2,
    ).run(_task("general"), run_id="run-1")

    assert tools.actions == []
    assert result.observations[0].kind == "model_observation"
    assert result.observations[0].trust_level == "model"


def test_kernel_rejects_platform_only_arguments_from_the_model() -> None:
    tools = RecordingTools([])
    result = AgentKernel(
        model=QueueModel(
            [
                AgentAction(
                    kind=ActionKind.TOOL,
                    tool_id="shell.execute",
                    arguments={
                        "command": "id",
                        "session_id": "private-handle",
                        "cleanup_for": "mutation-private",
                    },
                ),
                AgentAction(kind=ActionKind.FINISH, finish_reason="stop"),
            ]
        ),
        tools=tools,
        capabilities=_capabilities(),
        checkpoint=MemoryCheckpoint(),
        max_steps=2,
    ).run(_task("general"), run_id="run-private-args")

    assert tools.actions == []
    assert result.observations[0].kind == "model_protocol_error"
    assert "cleanup_for" in result.observations[0].summary
    assert "session_id" in result.observations[0].summary


def test_kernel_pauses_for_user_and_exposes_no_internal_ids() -> None:
    model = QueueModel(
        [AgentAction(kind=ActionKind.ASK, question="Which repository should I audit?")]
    )

    result = AgentKernel(
        model=model,
        tools=RecordingTools([]),
        capabilities=_capabilities(),
        checkpoint=MemoryCheckpoint(),
        max_steps=2,
    ).run(_task(), run_id="run-1")

    assert result.status == RunStatus.PAUSED
    assert result.reason == TerminationReason.AWAITING_USER


def test_kernel_returns_truthful_partial_when_step_budget_is_exhausted() -> None:
    tools = RecordingTools(
        [
            Observation(
                observation_id="obs-1",
                run_id="run-1",
                step=0,
                kind="tool",
                summary="still working",
            )
        ]
    )
    model = QueueModel(
        [AgentAction(kind=ActionKind.TOOL, tool_id="shell.execute")]
    )

    result = AgentKernel(
        model=model,
        tools=tools,
        capabilities=_capabilities(),
        checkpoint=MemoryCheckpoint(),
        max_steps=1,
    ).run(_task(), run_id="run-1")

    assert result.status == RunStatus.PARTIAL
    assert result.reason == TerminationReason.BUDGET_EXHAUSTED


def test_kernel_exposes_remaining_step_budget_to_model_context() -> None:
    class RecordingQueueModel(QueueModel):
        def __init__(self, actions: list[AgentAction]) -> None:
            super().__init__(actions)
            self.contexts: list[ModelVisibleContext] = []

        def decide(
            self,
            context: ModelVisibleContext,
            capabilities: tuple[CapabilityDescriptor, ...],
        ) -> AgentAction:
            self.contexts.append(context)
            return super().decide(context, capabilities)

    model = RecordingQueueModel(
        [
            AgentAction(kind=ActionKind.TOOL, tool_id="shell.execute"),
            AgentAction(kind=ActionKind.FINISH, finish_reason="done"),
        ]
    )
    result = AgentKernel(
        model=model,
        tools=RecordingTools(
            [
                Observation(
                    observation_id="obs-remaining-step",
                    run_id="run-remaining-step",
                    step=0,
                    kind="tool",
                    summary="step consumed",
                )
            ]
        ),
        capabilities=_capabilities(),
        checkpoint=MemoryCheckpoint(),
        verifier=ConstantVerifier("accepted"),
        max_steps=3,
    ).run(_task("general"), run_id="run-remaining-step")

    assert result.status == RunStatus.SUCCEEDED
    assert [context.remaining_steps for context in model.contexts] == [3, 2]


def test_kernel_reminds_model_of_finalization_reserve_without_changing_stable_prefix() -> None:
    class RecordingUsageModel(QueueModel):
        def __init__(self, actions: list[AgentAction]) -> None:
            super().__init__(actions)
            self.contexts: list[ModelVisibleContext] = []
            self.last_usage: dict[str, Any] = {}

        def decide(
            self,
            context: ModelVisibleContext,
            capabilities: tuple[CapabilityDescriptor, ...],
        ) -> AgentAction:
            self.contexts.append(context)
            self.last_usage = (
                {
                    "prompt_tokens": 600,
                    "cached_prompt_tokens": 50,
                    "uncached_prompt_tokens": 550,
                    "completion_tokens": 400,
                    "estimated_cost_usd": 0.01,
                }
                if len(self.contexts) == 1
                else {}
            )
            return super().decide(context, capabilities)

    ledger = ExecutionBudgetLedger(
        run_limits=ExecutionBudgetLimits(
            max_uncached_tokens=1_000,
            max_cost_usd=10.0,
            max_tool_calls=10,
        ),
        root_instance_id="run-reserve-root",
    )
    ledger.register_instance("run-reserve-root")
    model = RecordingUsageModel(
        [
            AgentAction(kind=ActionKind.TOOL, tool_id="shell.execute"),
            AgentAction(kind=ActionKind.FINISH, finish_reason="done"),
        ]
    )
    result = AgentKernel(
        model=model,
        tools=RecordingTools(
            [
                Observation(
                    observation_id="obs-reserve",
                    run_id="run-reserve",
                    step=0,
                    kind="tool",
                    summary="step consumed",
                )
            ]
        ),
        capabilities=_capabilities(),
        checkpoint=MemoryCheckpoint(),
        verifier=ConstantVerifier("accepted"),
        max_steps=10,
        execution_budget=ledger,
    ).run(_task("general"), run_id="run-reserve")

    assert result.status == RunStatus.SUCCEEDED
    assert len(model.contexts) == 2
    assert model.contexts[0].stable_prefix_sha256 == model.contexts[1].stable_prefix_sha256
    reminder = "\n".join(model.contexts[1].workboard.capability_guidance)
    assert "FINALIZATION RESERVE" in reminder
    assert "uncached_tokens" in reminder


def test_model_finish_without_a_platform_verifier_is_not_success() -> None:
    model = QueueModel(
        [AgentAction(kind=ActionKind.FINISH, finish_reason="model says done")]
    )

    result = AgentKernel(
        model=model,
        tools=RecordingTools([]),
        capabilities=_capabilities(),
        checkpoint=MemoryCheckpoint(),
        max_steps=1,
    ).run(_task("general"), run_id="run-1")

    assert result.status == RunStatus.PARTIAL
    assert result.reason == TerminationReason.MODEL_FINISHED


def test_rejected_finish_is_returned_to_the_model_as_an_observation() -> None:
    model = QueueModel(
        [
            AgentAction(kind=ActionKind.FINISH, finish_reason="first attempt"),
            AgentAction(kind=ActionKind.FINISH, finish_reason="second attempt"),
        ]
    )

    result = AgentKernel(
        model=model,
        tools=RecordingTools([]),
        capabilities=_capabilities(),
        checkpoint=MemoryCheckpoint(),
        verifier=ConstantVerifier("rejected", "missing target evidence"),
        max_steps=2,
    ).run(_task("general"), run_id="run-1")

    assert result.status == RunStatus.PARTIAL
    assert any(
        observation.kind == "verification"
        and observation.summary == "missing target evidence"
        for observation in result.observations
    )


def test_platform_terminal_cleanup_is_recorded_before_run_finish(
    tmp_path: Path,
) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "kernel-lifecycle.sqlite3")
    calls: list[tuple[str, str, RunStatus]] = []

    def cleaned(task: TaskSpec, run_id: str, status: RunStatus):
        calls.append((task.task_id, run_id, status))
        return {
            "schema_version": "netsec.runtime_v3_target_lifecycle_proof/1",
            "run_id": run_id,
            "cleanup_verified": True,
            "container_absent": True,
            "network_absent": True,
        }

    result = AgentKernel(
        model=QueueModel(
            [AgentAction(kind=ActionKind.FINISH, finish_reason="clean")]
        ),
        tools=RecordingTools([]),
        capabilities=_capabilities(),
        verifier=ConstantVerifier("accepted"),
        checkpoint=MemoryCheckpoint(),
        event_store=store,
        max_steps=1,
        terminal_cleanup=cleaned,
    ).run(_task("general"), run_id="run-cleanup-order")

    assert result.status == RunStatus.SUCCEEDED
    assert calls == [
        ("task-1", "run-cleanup-order", RunStatus.SUCCEEDED)
    ]
    types = [event.event_type for event in store.events("run-cleanup-order")]
    assert types.index(RunEventType.TARGET_DISPOSED) < types.index(
        RunEventType.RUN_FINISHED
    )

    failed_cleanup = AgentKernel(
        model=QueueModel(
            [AgentAction(kind=ActionKind.FINISH, finish_reason="clean")]
        ),
        tools=RecordingTools([]),
        capabilities=_capabilities(),
        verifier=ConstantVerifier("accepted"),
        checkpoint=MemoryCheckpoint(),
        event_store=store,
        max_steps=1,
        terminal_cleanup=lambda task, run_id, status: {
            "schema_version": "netsec.runtime_v3_target_lifecycle_proof/1",
            "run_id": run_id,
            "cleanup_verified": False,
            "errors": ["container still present"],
        },
    ).run(_task("general"), run_id="run-cleanup-failed")

    assert failed_cleanup.status == RunStatus.PARTIAL
    assert failed_cleanup.reason == TerminationReason.CLEANUP_UNVERIFIED
    assert any(
        event.event_type == RunEventType.TARGET_DISPOSED
        and event.payload.get("cleanup_verified") is False
        for event in store.events("run-cleanup-failed")
    )
    store.close()


def test_cancel_stored_does_not_collide_with_legacy_target_disposed_key(
    tmp_path: Path,
) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "kernel-legacy-disposal.sqlite3")
    run_id = "run-legacy-disposal"
    task = _task("general")
    store.create_run(run_id, task)
    store.append_event(
        run_id,
        RunEventType.RUN_STARTED,
        {"status": "running"},
        idempotency_key="legacy-run-started",
    )
    legacy_key = f"target-disposed:{run_id}:2"
    store.append_event(
        run_id,
        RunEventType.TARGET_DISPOSED,
        {
            "schema_version": "netsec.runtime_v3_target_lifecycle_proof/1",
            "run_id": run_id,
            "generation": 2,
            "cleanup_verified": True,
            "container_absent": True,
            "network_absent": True,
            "at": "2026-12-30T17:20:15+00:00",
        },
        actor="platform",
        idempotency_key=legacy_key,
    )
    lease = store.acquire_lease(
        run_id,
        "legacy-cleanup-test",
        ttl_seconds=60,
    )

    result = AgentKernel.cancel_stored(
        event_store=store,
        run_id=run_id,
        reason="stale_smoke_cleanup",
        lease=lease,
        terminal_cleanup=lambda _task, _run_id, _status: {
            "schema_version": "netsec.runtime_v3_target_lifecycle_proof/1",
            "run_id": _run_id,
            "generation": 2,
            "cleanup_verified": True,
            "container_absent": True,
            "network_absent": True,
            "at": "2027-01-02T02:00:00+00:00",
        },
    )

    assert result.status is RunStatus.CANCELLED
    disposed = [
        event
        for event in store.events(run_id)
        if event.event_type is RunEventType.TARGET_DISPOSED
    ]
    assert len(disposed) == 2
    assert disposed[0].idempotency_key == legacy_key
    assert disposed[1].idempotency_key != legacy_key
    store.release_lease(lease)
    store.close()


def test_target_disposed_event_key_is_semantic_and_generation_scoped() -> None:
    from agent.kernel.terminal_lifecycle import target_disposed_event_key

    proof = {
        "run_id": "run-key",
        "generation": 2,
        "cleanup_verified": True,
        "container_absent": True,
        "network_absent": True,
        "at": "2027-01-01T00:00:00+00:00",
    }
    same_attempt = {
        **proof,
        "at": "2027-01-02T00:00:00+00:00",
    }
    changed = {
        **proof,
        "network_absent": False,
    }

    assert target_disposed_event_key("run-key", proof) == (
        target_disposed_event_key("run-key", same_attempt)
    )
    assert target_disposed_event_key("run-key", proof) != (
        target_disposed_event_key("run-key", changed)
    )


def test_tool_sessions_close_before_target_disposal() -> None:
    order: list[str] = []
    tools = RecordingTools([])

    def cleanup_runtime() -> None:
        order.append("tool_sessions")

    def cleanup_target(task: TaskSpec, run_id: str, status: RunStatus):
        assert order == ["tool_sessions"]
        order.append("target_disposal")
        return {
            "schema_version": "netsec.runtime_v3_target_lifecycle_proof/1",
            "run_id": run_id,
            "cleanup_verified": True,
            "container_absent": True,
            "network_absent": True,
        }

    tools.cleanup_runtime = cleanup_runtime  # type: ignore[attr-defined]
    result = AgentKernel(
        model=QueueModel(
            [AgentAction(kind=ActionKind.FINISH, finish_reason="clean")]
        ),
        tools=tools,
        capabilities=_capabilities(),
        verifier=ConstantVerifier("accepted"),
        checkpoint=MemoryCheckpoint(),
        max_steps=1,
        terminal_cleanup=cleanup_target,
    ).run(_task("general"), run_id="run-tool-cleanup-order")

    assert result.status == RunStatus.SUCCEEDED
    assert order == ["tool_sessions", "target_disposal"]

