from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from agent.runtime import AgentKernel, EvidenceLedger, ToolRuntime, ToolRuntimeAdapter
from netsec_runtime_v3_contracts import (
    ActionKind,
    AgentAction,
    CapabilityDescriptor,
    JudgeDecision,
    ModelVisibleContext,
    Observation,
    TaskSpec,
    VerificationResult,
)


class SingleCapabilityModel:
    def __init__(self, capability_id: str, arguments: Mapping[str, Any]) -> None:
        self.capability_id = capability_id
        self.arguments = dict(arguments)
        self.phase = 0

    def decide(
        self,
        context: ModelVisibleContext,
        capabilities: tuple[CapabilityDescriptor, ...],
    ) -> AgentAction:
        del context, capabilities
        if self.phase == 0:
            self.phase = 1
            return AgentAction(
                kind=ActionKind.TOOL,
                tool_id=self.capability_id,
                arguments=self.arguments,
            )
        if self.phase == 1:
            self.phase = 2
            return AgentAction(
                kind=ActionKind.OBSERVATION,
                observation="The capability produced evidence-bound observation data.",
            )
        return AgentAction(kind=ActionKind.FINISH, finish_reason="evidence verified")


class AcceptedVerifier:
    def verify(
        self,
        task: TaskSpec,
        action: AgentAction,
        observations: tuple[Observation, ...],
    ) -> VerificationResult:
        del task, action
        evidence_ids = tuple(
            evidence.evidence_id
            for observation in observations
            for evidence in observation.evidence_refs
        )
        if not evidence_ids:
            return VerificationResult(
                status="rejected",
                message="fixture requires at least one evidence-bound observation",
                evidence_refs=(),
            )
        return VerificationResult(status="accepted", evidence_refs=evidence_ids)


class AcceptedJudge:
    last_usage: dict[str, object] = {}

    def judge(self, claim, evidence):
        del evidence
        return JudgeDecision(
            status="accepted",
            reason="the evidence-bound observation satisfies the fixture claim",
            evidence_refs=claim.evidence_refs,
            judge_id="v46-fixture-judge",
        )


def run_agent_path(
    *,
    runtime: ToolRuntime,
    task: TaskSpec,
    capability_id: str,
    arguments: Mapping[str, Any],
    run_id: str,
):
    ledger = EvidenceLedger()
    kernel = AgentKernel(
        model=SingleCapabilityModel(capability_id, arguments),
        tools=ToolRuntimeAdapter(runtime),
        capabilities=runtime.registry.capabilities_for_task(task),
        verifier=AcceptedVerifier(),
        judge=AcceptedJudge(),
        evidence_ledger=ledger,
        max_steps=4,
    )
    return kernel.run(task, run_id=run_id), ledger


__all__ = ["run_agent_path"]
