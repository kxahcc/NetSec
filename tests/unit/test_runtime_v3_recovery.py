from __future__ import annotations

import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))

from netsec_agent_framework.runtime_v3 import (  # noqa: E402
    AgentKernel,
    ModelProviderAdapter,
)
from netsec_agent_framework.runtime_v3.errors import ProviderUnavailableError  # noqa: E402
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionErrorCode,
    ActionKind,
    AgentAction,
    CapabilityDescriptor,
    ModelVisibleContext,
    Observation,
    RunStatus,
    TaskSpec,
    TerminationReason,
    VerificationResult,
)


class TransientModel:
    def __init__(self) -> None:
        self.calls = 0

    def decide(
        self,
        context: ModelVisibleContext,
        capabilities: tuple[CapabilityDescriptor, ...],
    ) -> AgentAction:
        self.calls += 1
        if self.calls == 1:
            raise ProviderUnavailableError("temporary disconnect")
        return AgentAction(kind=ActionKind.FINISH, finish_reason="recovered")


class MalformedThenValidModel:
    def __init__(self) -> None:
        self.calls = 0

    def decide(
        self,
        context: ModelVisibleContext,
        capabilities: tuple[CapabilityDescriptor, ...],
    ):
        self.calls += 1
        if self.calls == 1:
            return {"kind": "tool", "arguments": {}}
        return AgentAction(kind=ActionKind.FINISH, finish_reason="recovered")


class AlwaysMalformedModel:
    def decide(
        self,
        context: ModelVisibleContext,
        capabilities: tuple[CapabilityDescriptor, ...],
    ):
        return {"kind": "tool", "arguments": {}}


class NoTools:
    def execute(
        self,
        run_id: str,
        step: int,
        action: AgentAction,
        task: TaskSpec,
    ) -> Observation:
        raise AssertionError("tool must not run")


class AcceptedVerifier:
    def verify(
        self,
        task: TaskSpec,
        action: AgentAction,
        observations: tuple[Observation, ...],
    ) -> VerificationResult:
        return VerificationResult(status="accepted")


def _task() -> TaskSpec:
    return TaskSpec(
        task_id="task-recovery",
        objective="Recover from provider and model protocol failures.",
        task_type="general",
    )


def test_transient_provider_disconnect_recovers() -> None:
    result = AgentKernel(
        model=TransientModel(),
        tools=NoTools(),
        capabilities=(),
        verifier=AcceptedVerifier(),
        max_steps=1,
        provider_retry_limit=1,
    ).run(_task(), run_id="run-provider")

    assert result.status == RunStatus.SUCCEEDED
    assert result.reason == TerminationReason.OBJECTIVE_VERIFIED
    assert result.observations[0].error_code == ActionErrorCode.PROVIDER_ERROR
    assert result.observations[0].retryable is True


def test_malformed_model_action_is_fed_back_and_recovered() -> None:
    result = AgentKernel(
        model=MalformedThenValidModel(),
        tools=NoTools(),
        capabilities=(),
        verifier=AcceptedVerifier(),
        max_steps=2,
    ).run(_task(), run_id="run-model")

    assert result.status == RunStatus.SUCCEEDED
    assert result.observations[0].error_code == ActionErrorCode.INVALID_ARGUMENT
    assert "tool action requires tool_id" in result.observations[0].summary


def test_persistent_malformed_actions_fail_with_bounded_classification() -> None:
    result = AgentKernel(
        model=AlwaysMalformedModel(),
        tools=NoTools(),
        capabilities=(),
        verifier=AcceptedVerifier(),
        max_steps=4,
        max_protocol_failures=2,
    ).run(_task(), run_id="run-bounded")

    assert result.status == RunStatus.FAILED
    assert result.reason == TerminationReason.MODEL_PROTOCOL_FAILED


def test_model_provider_adapter_retries_transient_errors() -> None:
    attempts = 0

    def call(
        context: ModelVisibleContext,
        capabilities: tuple[CapabilityDescriptor, ...],
    ):
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise ProviderUnavailableError("offline")
        return AgentAction(kind=ActionKind.FINISH, finish_reason="done")

    adapter = ModelProviderAdapter(call=call, max_attempts=2)
    action = adapter.decide(
        ModelVisibleContext(run_id="run-1", step=0, objective="test"),
        (),
    )

    assert action.kind == ActionKind.FINISH
    assert attempts == 2
