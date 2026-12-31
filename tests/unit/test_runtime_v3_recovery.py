from __future__ import annotations

import sys
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from agent.runtime import (  # noqa: E402
    AgentKernel,
    ModelProviderAdapter,
)
from agent.kernel.errors import ProviderUnavailableError  # noqa: E402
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


def test_model_provider_adapter_does_not_retry_nonretryable_failure() -> None:
    attempts = 0

    def call(
        context: ModelVisibleContext,
        capabilities: tuple[CapabilityDescriptor, ...],
    ):
        nonlocal attempts
        del context, capabilities
        attempts += 1
        raise ProviderUnavailableError(
            "provider authentication failed",
            retryable=False,
            status_code=401,
            failure_kind="authentication",
        )

    adapter = ModelProviderAdapter(call=call, max_attempts=4)
    with pytest.raises(ProviderUnavailableError) as raised:
        adapter.decide(
            ModelVisibleContext(run_id="run-auth", step=0, objective="test"),
            (),
        )
    assert attempts == 1
    assert raised.value.retryable is False
    assert raised.value.status_code == 401


def test_model_provider_adapter_hands_positive_retry_after_to_circuit() -> None:
    attempts = 0

    def call(
        context: ModelVisibleContext,
        capabilities: tuple[CapabilityDescriptor, ...],
    ):
        nonlocal attempts
        del context, capabilities
        attempts += 1
        raise ProviderUnavailableError(
            "provider rate limited",
            retryable=True,
            status_code=429,
            retry_after_seconds=17.0,
            failure_kind="rate_limit",
        )

    adapter = ModelProviderAdapter(call=call, max_attempts=4)
    with pytest.raises(ProviderUnavailableError) as raised:
        adapter.decide(
            ModelVisibleContext(run_id="run-rate", step=0, objective="test"),
            (),
        )
    assert attempts == 1
    assert raised.value.retry_after_seconds == 17.0
