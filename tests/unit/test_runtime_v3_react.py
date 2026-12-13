from __future__ import annotations

import sys
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))

from netsec_agent_framework.runtime_v3 import AgentKernel  # noqa: E402
from netsec_agent_framework.runtime_v3.errors import (  # noqa: E402
    PolicyBlockedError,
    ScopeDeniedError,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionErrorCode,
    ActionKind,
    AgentAction,
    CapabilityDescriptor,
    EvidenceRef,
    ModelVisibleContext,
    Observation,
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


class ReflectingModel:
    def __init__(self) -> None:
        self.calls = 0

    def decide(
        self,
        context: ModelVisibleContext,
        capabilities: tuple[CapabilityDescriptor, ...],
    ) -> AgentAction:
        self.calls += 1
        if self.calls == 1:
            return AgentAction(kind=ActionKind.TOOL, tool_id="fixture.read")
        if self.calls == 2:
            assert context.latest_observations[-1]["error_code"] == "policy_blocked"
            return AgentAction(
                kind=ActionKind.TOOL,
                tool_id="fixture.read",
                arguments={"mode": "safe"},
            )
        assert context.latest_observations[-1]["has_evidence"] is True
        assert context.evidence_pointers[0]["evidence_id"] == "evidence-1"
        assert context.workboard.evidence_ids == ("evidence-1",)
        return AgentAction(kind=ActionKind.FINISH, finish_reason="evidence observed")


class ReflectingTools:
    def __init__(self) -> None:
        self.calls = 0
        self.invocations: list[AgentAction] = []

    def execute(
        self,
        run_id: str,
        step: int,
        action: AgentAction,
        task: TaskSpec,
    ) -> Observation:
        self.calls += 1
        self.invocations.append(action)
        if self.calls == 1:
            raise PolicyBlockedError("provider refused the unsafe mode")
        return Observation(
            observation_id="obs-safe",
            run_id=run_id,
            step=step,
            kind="fixture_result",
            source_capability="fixture.read",
            summary="safe result",
            evidence_refs=(
                EvidenceRef(
                    evidence_id="evidence-1",
                    observation_id="obs-safe",
                    kind="fixture",
                    summary="target-bound evidence",
                ),
            ),
        )


class AcceptedVerifier:
    def verify(
        self,
        task: TaskSpec,
        action: AgentAction,
        observations: tuple[Observation, ...],
    ) -> VerificationResult:
        return VerificationResult(status="accepted")


class RaisingTools:
    def __init__(self, error: Exception) -> None:
        self.error = error

    def execute(
        self,
        run_id: str,
        step: int,
        action: AgentAction,
        task: TaskSpec,
    ) -> Observation:
        raise self.error


class FinishModel:
    def decide(
        self,
        context: ModelVisibleContext,
        capabilities: tuple[CapabilityDescriptor, ...],
    ) -> AgentAction:
        return AgentAction(kind=ActionKind.FINISH, finish_reason="normalized")


def test_react_reflects_on_normalized_tool_failure() -> None:
    tools = ReflectingTools()
    model = ReflectingModel()

    result = AgentKernel(
        model=model,
        tools=tools,
        capabilities=(
            CapabilityDescriptor(
                capability_id="fixture.read",
                domains=("fixture",),
                description="Read a fixture.",
            ),
        ),
        verifier=AcceptedVerifier(),
        max_steps=3,
    ).run(
        TaskSpec(
            task_id="task-react",
            objective="Read the fixture after correcting the failed attempt.",
            task_type="general",
            capability_ids=("fixture.read",),
        ),
        run_id="run-react",
    )

    assert result.status == RunStatus.SUCCEEDED
    assert result.reason == TerminationReason.OBJECTIVE_VERIFIED
    assert tools.calls == 2
    assert len(result.steps) == 3
    assert result.observations[0].error_code == ActionErrorCode.POLICY_BLOCKED


@pytest.mark.parametrize(
    ("error", "error_code", "status", "retryable"),
    [
        (TimeoutError("slow"), ActionErrorCode.TIMEOUT, "error", True),
        (
            PolicyBlockedError("blocked"),
            ActionErrorCode.POLICY_BLOCKED,
            "blocked",
            False,
        ),
        (ScopeDeniedError("outside"), ActionErrorCode.SCOPE_DENIED, "blocked", False),
        (ConnectionError("reset"), ActionErrorCode.TRANSPORT_ERROR, "error", True),
        (RuntimeError("broken"), ActionErrorCode.TOOL_CRASHED, "error", False),
    ],
)
def test_tool_errors_have_stable_taxonomy(
    error: Exception,
    error_code: ActionErrorCode,
    status: str,
    retryable: bool,
) -> None:
    result = AgentKernel(
        model=QueueModel(
            [
                AgentAction(kind=ActionKind.TOOL, tool_id="fixture.read"),
                AgentAction(kind=ActionKind.FINISH, finish_reason="observed"),
            ]
        ),
        tools=RaisingTools(error),
        capabilities=(
            CapabilityDescriptor(
                capability_id="fixture.read",
                domains=("fixture",),
                description="Read.",
            ),
        ),
        verifier=AcceptedVerifier(),
        max_steps=2,
    ).run(
        TaskSpec(
            task_id="task-error",
            objective="Normalize a tool error.",
            task_type="general",
            capability_ids=("fixture.read",),
        ),
        run_id="run-error",
    )

    observation = result.observations[0]
    assert observation.error_code == error_code
    assert observation.status == status
    assert observation.retryable is retryable
