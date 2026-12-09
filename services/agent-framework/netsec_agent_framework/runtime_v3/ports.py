from __future__ import annotations

from typing import Any, Mapping, Protocol

from netsec_runtime_v3_contracts import (
    AgentAction,
    CapabilityDescriptor,
    ModelVisibleContext,
    Observation,
    TaskSpec,
    VerificationResult,
)


class ModelPort(Protocol):
    def decide(
        self,
        context: ModelVisibleContext,
        capabilities: tuple[CapabilityDescriptor, ...],
    ) -> AgentAction: ...


class ToolPort(Protocol):
    def execute(
        self,
        run_id: str,
        step: int,
        action: AgentAction,
        task: TaskSpec,
    ) -> Observation: ...


class CheckpointPort(Protocol):
    def load(self, run_id: str) -> Mapping[str, Any] | None: ...

    def save(self, run_id: str, payload: Mapping[str, Any]) -> None: ...


class VerifierPort(Protocol):
    def verify(
        self,
        task: TaskSpec,
        action: AgentAction,
        observations: tuple[Observation, ...],
    ) -> VerificationResult: ...

