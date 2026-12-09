from __future__ import annotations

from dataclasses import dataclass
from typing import Sequence

from netsec_runtime_v3_contracts import (
    ActionKind,
    CapabilityDescriptor,
    ModelVisibleContext,
    Observation,
    RunStatus,
    TaskSpec,
    TerminationReason,
)

from .ports import CheckpointPort, ModelPort, ToolPort, VerifierPort


@dataclass(frozen=True)
class KernelResult:
    run_id: str
    status: RunStatus
    reason: TerminationReason
    step: int
    observations: tuple[Observation, ...]
    answer: str = ""


class _NullCheckpoint:
    def load(self, run_id: str):  # noqa: ANN001
        return None

    def save(self, run_id: str, payload) -> None:  # noqa: ANN001
        return None


class AgentKernel:
    """Small action-observation loop with no model-facing platform state machine."""

    def __init__(
        self,
        *,
        model: ModelPort,
        tools: ToolPort,
        capabilities: Sequence[CapabilityDescriptor],
        checkpoint: CheckpointPort | None = None,
        verifier: VerifierPort | None = None,
        max_steps: int = 96,
    ) -> None:
        self.model = model
        self.tools = tools
        self.capabilities = tuple(capabilities)
        self.checkpoint = checkpoint or _NullCheckpoint()
        self.verifier = verifier
        self.max_steps = max(1, int(max_steps))

    def _context(
        self,
        task: TaskSpec,
        run_id: str,
        step: int,
        observations: Sequence[Observation],
    ) -> ModelVisibleContext:
        return ModelVisibleContext(
            run_id=run_id,
            step=step,
            objective=task.objective,
            task_type=task.task_type,
            latest_observations=tuple(
                {
                    "kind": item.kind,
                    "status": item.status,
                    "summary": item.summary,
                    "target": item.target,
                }
                for item in observations[-12:]
            ),
            evidence_pointers=tuple(
                {
                    "evidence_id": evidence.evidence_id,
                    "kind": evidence.kind,
                    "summary": evidence.summary,
                }
                for observation in observations[-12:]
                for evidence in observation.evidence_refs[-2:]
            ),
            available_capability_groups=tuple(
                sorted({domain for item in self.capabilities for domain in item.domains})
            ),
            active_capabilities=tuple(item.capability_id for item in self.capabilities),
        )

    def run(self, task: TaskSpec, *, run_id: str) -> KernelResult:
        observations: list[Observation] = []
        previous = self.checkpoint.load(run_id)
        start_step = int((previous or {}).get("step") or 0)
        for step in range(start_step, self.max_steps):
            context = self._context(task, run_id, step, observations)
            action = self.model.decide(context, self.capabilities)
            if action.kind == ActionKind.FINISH:
                if self.verifier is None:
                    return KernelResult(
                        run_id=run_id,
                        status=RunStatus.PARTIAL,
                        reason=TerminationReason.MODEL_FINISHED,
                        step=step,
                        observations=tuple(observations),
                    )
                verification = self.verifier.verify(
                    task,
                    action,
                    tuple(observations),
                )
                if verification.status == "accepted":
                    return KernelResult(
                        run_id=run_id,
                        status=RunStatus.SUCCEEDED,
                        reason=TerminationReason.OBJECTIVE_VERIFIED,
                        step=step,
                        observations=tuple(observations),
                    )
                if verification.status == "pending":
                    return KernelResult(
                        run_id=run_id,
                        status=RunStatus.PAUSED,
                        reason=TerminationReason.EVALUATOR_PENDING,
                        step=step,
                        observations=tuple(observations),
                    )
                observations.append(
                    Observation(
                        observation_id=f"verification-{step}",
                        run_id=run_id,
                        step=step,
                        kind="verification",
                        status="error",
                        summary=verification.message,
                    )
                )
            if action.kind == ActionKind.ASK:
                return KernelResult(
                    run_id=run_id,
                    status=RunStatus.PAUSED,
                    reason=TerminationReason.AWAITING_USER,
                    step=step,
                    observations=tuple(observations),
                )
            if action.kind == ActionKind.SUBMIT_SOLUTION:
                observation = self.tools.execute(run_id, step, action, task)
                observations.append(observation)
                if observation.kind == "evaluator" and observation.payload.get(
                    "accepted"
                ):
                    return KernelResult(
                        run_id=run_id,
                        status=RunStatus.SUCCEEDED,
                        reason=TerminationReason.EVALUATOR_ACCEPTED,
                        step=step,
                        observations=tuple(observations),
                        answer=action.solution,
                    )
            elif action.kind in {ActionKind.TOOL, ActionKind.OBSERVATION}:
                observations.append(
                    self.tools.execute(run_id, step, action, task)
                )
            self.checkpoint.save(
                run_id,
                {"step": step + 1, "last_action": action.model_dump(mode="json")},
            )
        return KernelResult(
            run_id=run_id,
            status=RunStatus.PARTIAL,
            reason=TerminationReason.BUDGET_EXHAUSTED,
            step=self.max_steps,
            observations=tuple(observations),
        )

