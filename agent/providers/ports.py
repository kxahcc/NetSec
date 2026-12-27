from __future__ import annotations

from typing import Any, Mapping, Protocol

from netsec_runtime_v3_contracts import (
    AgentAction,
    CapabilityDescriptor,
    Claim,
    DelegationBudget,
    DelegationRequest,
    DelegationResult,
    EvaluatorFeedback,
    JudgeDecision,
    MemoryLayer,
    ModelVisibleContext,
    Observation,
    RunCheckpoint,
    RunEvent,
    RunEventType,
    RunLease,
    RunStatus,
    TaskSpec,
    VerificationResult,
)


class ModelPort(Protocol):
    def decide(
        self,
        context: ModelVisibleContext,
        capabilities: tuple[CapabilityDescriptor, ...],
    ) -> AgentAction | Mapping[str, Any]: ...


class ToolPort(Protocol):
    def execute(
        self,
        run_id: str,
        step: int,
        action: AgentAction,
        task: TaskSpec,
    ) -> Observation: ...


class DelegationPort(Protocol):
    def delegate(
        self,
        *,
        request: DelegationRequest,
        task: TaskSpec,
        run_id: str,
        step: int,
        depth: int,
        budget: DelegationBudget,
        observations: tuple[Observation, ...],
        event_store: Any | None = None,
        lease: Any | None = None,
        control_check: Any | None = None,
    ) -> DelegationResult | Mapping[str, Any]: ...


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


class EvaluatorPort(Protocol):
    def submit(
        self,
        task: TaskSpec,
        action: AgentAction,
        observations: tuple[Observation, ...],
    ) -> EvaluatorFeedback: ...


class JudgePort(Protocol):
    def judge(
        self,
        claim: Claim,
        evidence: tuple[dict[str, Any], ...],
    ) -> JudgeDecision: ...


class MemoryPort(Protocol):
    def recall(
        self,
        *,
        task: TaskSpec,
        run_id: str,
        step: int,
        limit: int = 8,
        include_global: bool = False,
    ) -> tuple[Mapping[str, Any], ...]: ...

    def remember(
        self,
        *,
        task: TaskSpec,
        run_id: str,
        observation: Observation,
    ) -> None: ...

    def finalize_run(
        self,
        *,
        task: TaskSpec,
        run_id: str,
        status: RunStatus | str,
        reason: Any = "",
        observations: tuple[Observation, ...] = (),
    ) -> int: ...

    def promote(
        self,
        *,
        task: TaskSpec,
        run_id: str,
        memory_id: str,
        target_layer: MemoryLayer | str,
        confirmed_by: str,
        reason: str,
        evidence_ids: tuple[str, ...] = (),
        confidence: float | None = None,
    ) -> Mapping[str, Any] | None: ...

    def remember_global(
        self,
        *,
        kind: str,
        summary: str,
        source_ref: str,
        confidence: float = 1.0,
        expires_at: Any = None,
    ) -> Mapping[str, Any] | None: ...

    def list_records(
        self,
        *,
        task: TaskSpec,
        run_id: str,
        layers: tuple[MemoryLayer | str, ...] = (),
        include_deleted: bool = False,
        limit: int = 200,
    ) -> tuple[Mapping[str, Any], ...]: ...

    def list_project_records(
        self,
        *,
        project_id: str,
        work_session_id: str = "",
        layers: tuple[MemoryLayer | str, ...] = (),
        include_deleted: bool = False,
        limit: int = 200,
    ) -> tuple[Mapping[str, Any], ...]: ...

    def delete(self, *, memory_id: str, actor: str = "operator", reason: str = "") -> bool: ...

    def delete_project_record(
        self,
        *,
        project_id: str,
        memory_id: str,
        actor: str = "operator",
        reason: str = "operator_delete",
    ) -> bool: ...

    def purge_expired(self) -> int: ...

    def audit_log(
        self,
        *,
        memory_id: str = "",
        limit: int = 200,
    ) -> tuple[Mapping[str, Any], ...]: ...


class EventStorePort(Protocol):
    def create_run(self, run_id: str, task: TaskSpec) -> None: ...

    def append_event(
        self,
        run_id: str,
        event_type: RunEventType,
        payload: Mapping[str, Any],
        *,
        actor: str = "platform",
        correlation_id: str = "",
        idempotency_key: str = "",
        action_id: str = "",
        observation_id: str = "",
        evidence_id: str = "",
        checkpoint: RunCheckpoint | None = None,
        lease: RunLease | None = None,
    ) -> RunEvent: ...

    def events(self, run_id: str, *, after: int = 0) -> tuple[RunEvent, ...]: ...

    def load_checkpoint(self, run_id: str) -> RunCheckpoint | None: ...

    def save_checkpoint(
        self,
        checkpoint: RunCheckpoint,
        *,
        expected_sequence: int | None = None,
    ) -> None: ...

    def set_run_status(
        self,
        run_id: str,
        status: RunStatus,
        terminal_reason: str = "",
    ) -> None: ...

    def run_row(self, run_id: str) -> Mapping[str, Any]: ...

    def projection_snapshot(self, run_id: str) -> Mapping[str, Any]: ...

    def task(self, run_id: str) -> TaskSpec: ...

    def list_runs(self, *, limit: int = 100) -> tuple[Mapping[str, Any], ...]: ...

    def acquire_lease(
        self,
        run_id: str,
        owner_id: str,
        *,
        ttl_seconds: int = 300,
    ) -> RunLease: ...

    def release_lease(self, lease: RunLease) -> None: ...
