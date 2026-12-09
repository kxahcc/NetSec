from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any, Mapping, Sequence

from netsec_runtime_v3_contracts import (
    ActionErrorCode,
    ActionKind,
    AgentAction,
    CapabilityDescriptor,
    EffectClass,
    EvaluatorFeedback,
    ModelVisibleContext,
    Observation,
    OutcomeContract,
    OutcomeKind,
    RunCheckpoint,
    RunEvent,
    RunEventType,
    RunStatus,
    TaskSpec,
    TerminationReason,
)

from .ports import (
    CheckpointPort,
    EvaluatorPort,
    EventStorePort,
    ModelPort,
    ToolPort,
    VerifierPort,
)
from .context import RuntimeV3ContextBuilder
from .reporting import RuntimeReportBuilder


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


_OUTCOME_BY_TASK_TYPE = {
    "ctf": OutcomeKind.CTF,
    "benchmark": OutcomeKind.BENCHMARK,
    "web": OutcomeKind.WEB,
    "api": OutcomeKind.API,
    "whitebox": OutcomeKind.WHITEBOX,
    "cryptography": OutcomeKind.CRYPTO,
    "reverse": OutcomeKind.REVERSE,
    "forensics": OutcomeKind.FORENSICS,
    "host": OutcomeKind.HOST,
    "general": OutcomeKind.OPEN_ENDED,
}


def outcome_contract_for_task(task: TaskSpec) -> OutcomeContract:
    if task.outcome_contract is not None:
        return task.outcome_contract
    kind = _OUTCOME_BY_TASK_TYPE[task.task_type]
    return OutcomeContract(
        outcome_id=f"inferred:{task.task_id}",
        kind=kind,
        evaluator_required=kind in {OutcomeKind.CTF, OutcomeKind.BENCHMARK},
        cleanup_required=kind in {OutcomeKind.HOST, OutcomeKind.WEB, OutcomeKind.API},
    )


def _canonical_json(value: object) -> str:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )


def _action_id(run_id: str, step: int, action: AgentAction) -> str:
    digest = hashlib.sha256(
        _canonical_json(
            {
                "run_id": run_id,
                "step": step,
                "action": action.model_dump(mode="json"),
            }
        ).encode("utf-8")
    ).hexdigest()
    return f"action-{digest[:24]}"


class AgentKernel:
    """Action-observation kernel with evaluator authority and durable event history."""

    def __init__(
        self,
        *,
        model: ModelPort,
        tools: ToolPort,
        capabilities: Sequence[CapabilityDescriptor],
        checkpoint: CheckpointPort | None = None,
        verifier: VerifierPort | None = None,
        evaluator: EvaluatorPort | None = None,
        event_store: EventStorePort | None = None,
        max_steps: int = 96,
        build_identity: str = "",
        model_identity: str = "",
        provider_identity: str = "",
        report_builder: RuntimeReportBuilder | None = None,
    ) -> None:
        self.model = model
        self.tools = tools
        self.capabilities = tuple(capabilities)
        self.checkpoint = checkpoint or _NullCheckpoint()
        self.verifier = verifier
        self.evaluator = evaluator
        self.event_store = event_store
        self.context_builder = RuntimeV3ContextBuilder()
        self.max_steps = max(1, int(max_steps))
        self.build_identity = build_identity
        self.model_identity = model_identity
        self.provider_identity = provider_identity
        self.report_builder = report_builder or RuntimeReportBuilder()

    def _capabilities_for_task(self, task: TaskSpec) -> tuple[CapabilityDescriptor, ...]:
        if task.capability_ids:
            wanted = set(task.capability_ids)
            return tuple(
                item for item in self.capabilities if item.capability_id in wanted
            )
        if task.capability_packs:
            packs = {item.casefold() for item in task.capability_packs}
            return tuple(
                item
                for item in self.capabilities
                if not item.domains
                or bool({domain.casefold() for domain in item.domains} & packs)
            )
        return self.capabilities

    def _context(
        self,
        task: TaskSpec,
        run_id: str,
        step: int,
        observations: Sequence[Observation],
        capabilities: Sequence[CapabilityDescriptor],
        latest_evaluator: EvaluatorFeedback | None,
    ) -> ModelVisibleContext:
        return self.context_builder.build(
            run_id=run_id,
            step=step,
            task=task,
            observations=observations,
            capabilities=capabilities,
            latest_evaluator_feedback=latest_evaluator,
        )

    def _append_event(
        self,
        run_id: str,
        event_type: RunEventType,
        payload: Mapping[str, Any],
        *,
        actor: str,
        idempotency_key: str,
        checkpoint: RunCheckpoint | None = None,
    ) -> RunEvent | None:
        if self.event_store is None:
            return None
        return self.event_store.append_event(
            run_id,
            event_type,
            payload,
            actor=actor,
            correlation_id=run_id,
            idempotency_key=idempotency_key,
            action_id=str(payload.get("action_id") or ""),
            observation_id=str(payload.get("observation_id") or ""),
            evidence_id=str(payload.get("evidence_id") or ""),
            checkpoint=checkpoint,
        )

    @staticmethod
    def _mutation_state(observations: Sequence[Observation]) -> dict[str, Any]:
        pending: dict[str, dict[str, str]] = {}
        for observation in observations:
            payload = observation.payload
            mutation_id = str(payload.get("mutation_id") or "")
            cleanup_for = str(
                payload.get("cleanup_for")
                or payload.get("mutation_id")
                or ""
            )
            cleanup_proof = (
                str(payload.get("baseline_observation_id") or ""),
                str(payload.get("rollback_observation_id") or ""),
                str(payload.get("readback_observation_id") or ""),
            )
            if (
                payload.get("cleanup_verified") is True
                and cleanup_for
                and all(cleanup_proof)
            ):
                pending.pop(cleanup_for, None)
                continue
            if not (observation.cleanup_required or observation.side_effect_possible):
                continue
            mutation_id = mutation_id or observation.observation_id
            pending[mutation_id] = {
                "observation_id": observation.observation_id,
                "target": observation.target,
                "capability_id": observation.source_capability,
            }
        return {"pending": pending}

    def _checkpoint(
        self,
        *,
        run_id: str,
        observations: Sequence[Observation],
        next_step: int,
        latest_evaluator: EvaluatorFeedback | None,
        pending_action: Mapping[str, Any] | None = None,
        terminal_candidates: Sequence[str] = (),
    ) -> RunCheckpoint:
        return RunCheckpoint(
            run_id=run_id,
            event_sequence=0,
            context_generation=0,
            observation_pointers=tuple(
                dict.fromkeys(item.observation_id for item in observations)
            ),
            evidence_pointers=tuple(
                dict.fromkeys(
                    evidence.evidence_id
                    for item in observations
                    for evidence in item.evidence_refs
                )
            ),
            artifact_pointers=tuple(
                dict.fromkeys(
                    artifact.artifact_id
                    for item in observations
                    for artifact in item.artifact_refs
                )
            ),
            pending_action=dict(pending_action) if pending_action else None,
            latest_evaluator_feedback=latest_evaluator,
            mutation_state=self._mutation_state(observations),
            terminal_candidates=tuple(terminal_candidates),
            build_identity=self.build_identity,
            model_identity=self.model_identity,
            provider_identity=self.provider_identity,
            state={"next_step": next_step},
        )

    def _record_observation(
        self,
        run_id: str,
        step: int,
        observation: Observation,
        *,
        next_step: int,
        observations: Sequence[Observation],
        latest_evaluator: EvaluatorFeedback | None = None,
    ) -> Observation:
        if self.event_store is not None:
            for artifact in observation.artifact_refs:
                self._append_event(
                    run_id,
                    RunEventType.ARTIFACT_CREATED,
                    {
                        "artifact": artifact.model_dump(mode="json"),
                        "observation_id": observation.observation_id,
                    },
                    actor="platform",
                    idempotency_key=f"artifact:{artifact.artifact_id}",
                )
            for evidence in observation.evidence_refs:
                self._append_event(
                    run_id,
                    RunEventType.EVIDENCE_BOUND,
                    {
                        "evidence": evidence.model_dump(mode="json"),
                        "evidence_id": evidence.evidence_id,
                        "observation_id": observation.observation_id,
                    },
                    actor="platform",
                    idempotency_key=f"evidence:{evidence.evidence_id}",
                )
            mutation_id = str(
                observation.payload.get("mutation_id")
                or observation.payload.get("cleanup_for")
                or ""
            )
            if mutation_id and (
                observation.side_effect_possible or observation.cleanup_required
            ):
                self._append_event(
                    run_id,
                    RunEventType.MUTATION_STARTED,
                    {
                        "mutation_id": mutation_id,
                        "observation_id": observation.observation_id,
                        "summary": observation.summary,
                    },
                    actor="platform",
                    idempotency_key=f"mutation-started:{mutation_id}",
                )
            readback_id = str(
                observation.payload.get("readback_observation_id") or ""
            )
            if mutation_id and readback_id:
                self._append_event(
                    run_id,
                    RunEventType.MUTATION_READBACK,
                    {
                        "mutation_id": mutation_id,
                        "observation_id": observation.observation_id,
                        "readback_observation_id": readback_id,
                    },
                    actor="platform",
                    idempotency_key=f"mutation-readback:{mutation_id}:{readback_id}",
                )
            cleanup_proof = (
                str(observation.payload.get("baseline_observation_id") or ""),
                str(observation.payload.get("rollback_observation_id") or ""),
                str(observation.payload.get("readback_observation_id") or ""),
            )
            if (
                mutation_id
                and observation.payload.get("cleanup_verified") is True
                and all(cleanup_proof)
            ):
                self._append_event(
                    run_id,
                    RunEventType.MUTATION_CLEANED,
                    {
                        "mutation_id": mutation_id,
                        "observation_id": observation.observation_id,
                    },
                    actor="platform",
                    idempotency_key=f"mutation-cleaned:{mutation_id}",
                )
        checkpoint = self._checkpoint(
            run_id=run_id,
            observations=observations,
            next_step=next_step,
            latest_evaluator=latest_evaluator,
        )
        self._append_event(
            run_id,
            RunEventType.OBSERVATION_RECORDED,
            {
                "observation": observation.model_dump(mode="json"),
                "observation_id": observation.observation_id,
                "summary": observation.summary,
            },
            actor="platform",
            idempotency_key=f"observation:{observation.observation_id}",
            checkpoint=checkpoint,
        )
        if self.event_store is None:
            self.checkpoint.save(
                run_id,
                {
                    "step": next_step,
                    "context_generation": 0,
                    "pending_action": None,
                    "observation_pointers": list(checkpoint.observation_pointers),
                    "evidence_pointers": list(checkpoint.evidence_pointers),
                    "artifact_pointers": list(checkpoint.artifact_pointers),
                    "mutation_state": checkpoint.mutation_state,
                    "latest_evaluator_feedback": (
                        latest_evaluator.model_dump(mode="json")
                        if latest_evaluator
                        else None
                    ),
                },
            )
        return observation

    def _terminal(
        self,
        *,
        task: TaskSpec,
        run_id: str,
        status: RunStatus,
        reason: TerminationReason,
        step: int,
        observations: Sequence[Observation],
        answer: str = "",
        latest_evaluator: EvaluatorFeedback | None = None,
    ) -> KernelResult:
        outcome = outcome_contract_for_task(task)
        if (
            status == RunStatus.SUCCEEDED
            and outcome.cleanup_required
            and self._mutation_state(observations).get("pending")
        ):
            status = RunStatus.PARTIAL
            reason = TerminationReason.CLEANUP_UNVERIFIED
        report = self.report_builder.build(
            run_id=run_id,
            task=task,
            status=status,
            reason=reason,
            observations=observations,
        )
        checkpoint = self._checkpoint(
            run_id=run_id,
            observations=observations,
            next_step=step + 1,
            latest_evaluator=latest_evaluator,
            terminal_candidates=(reason.value,),
        )
        self._append_event(
            run_id,
            RunEventType.REPORT_STARTED,
            {"report_id": report.report_id},
            actor="platform",
            idempotency_key=f"report-start:{report.report_id}",
            checkpoint=checkpoint,
        )
        self._append_event(
            run_id,
            RunEventType.REPORT_COMPLETED,
            {
                "report": report.model_dump(mode="json"),
                "summary": "final report generated",
            },
            actor="platform",
            idempotency_key=f"report-complete:{report.report_id}",
        )
        self._append_event(
            run_id,
            RunEventType.RUN_FINISHED,
            {
                "status": status.value,
                "reason": reason.value,
                "answer": answer,
                "answer_present": bool(answer),
                "report_id": report.report_id,
                "summary": f"run finished: {status.value}/{reason.value}",
            },
            actor="platform",
            idempotency_key=f"terminal:{run_id}:{step}:{reason.value}",
            checkpoint=checkpoint,
        )
        if self.event_store is None:
            self.checkpoint.save(
                run_id,
                {
                    "step": step + 1,
                    "terminal": {"status": status.value, "reason": reason.value},
                    "mutation_state": checkpoint.mutation_state,
                },
            )
        return KernelResult(
            run_id=run_id,
            status=status,
            reason=reason,
            step=step,
            observations=tuple(observations),
            answer=answer,
        )

    def _pause(
        self,
        *,
        task: TaskSpec,
        run_id: str,
        step: int,
        reason: TerminationReason,
        observations: Sequence[Observation],
        latest_evaluator: EvaluatorFeedback | None = None,
    ) -> KernelResult:
        checkpoint = self._checkpoint(
            run_id=run_id,
            observations=observations,
            next_step=step + 1,
            latest_evaluator=latest_evaluator,
        )
        self._append_event(
            run_id,
            RunEventType.RUN_PAUSED,
            {"reason": reason.value},
            actor="platform",
            idempotency_key=f"pause:{run_id}:{step}:{reason.value}",
            checkpoint=checkpoint,
        )
        if self.event_store is not None:
            self.event_store.set_run_status(run_id, RunStatus.PAUSED, reason.value)
        else:
            self.checkpoint.save(
                run_id,
                {
                    "step": step + 1,
                    "pending_action": None,
                    "mutation_state": checkpoint.mutation_state,
                    "latest_evaluator_feedback": (
                        latest_evaluator.model_dump(mode="json")
                        if latest_evaluator
                        else None
                    ),
                },
            )
        return KernelResult(
            run_id=run_id,
            status=RunStatus.PAUSED,
            reason=reason,
            step=step,
            observations=tuple(observations),
        )

    def _recover_pending_action(
        self,
        *,
        task: TaskSpec,
        run_id: str,
        pending_action: Mapping[str, Any],
        observations: list[Observation],
        capabilities: Sequence[CapabilityDescriptor],
    ) -> tuple[Observation, EvaluatorFeedback | None, bool]:
        step = int(pending_action.get("step") or 0)
        action_id = str(pending_action.get("action_id") or "")
        call_id = str(pending_action.get("call_id") or action_id)
        kind = str(pending_action.get("kind") or "tool")
        if kind == "evaluator_submission":
            feedback = EvaluatorFeedback(
                status="unknown",
                message=(
                    "evaluator submission outcome is unknown after recovery; "
                    "do not claim success without an official verdict"
                ),
            )
            self._append_event(
                run_id,
                RunEventType.EVALUATOR_FEEDBACK,
                {
                    "feedback": feedback.model_dump(mode="json"),
                    "summary": "evaluator outcome unknown after recovery",
                },
                actor="evaluator",
                idempotency_key=f"evaluator-recovery:{action_id}",
            )
            observation = Observation(
                observation_id=f"obs-{run_id}-{step}-evaluator-recovery",
                run_id=run_id,
                step=step,
                kind="evaluator",
                status="unknown",
                source_capability="evaluator",
                trust_level="operator",
                summary=feedback.message,
            )
            observations.append(observation)
            self._record_observation(
                run_id,
                step,
                observation,
                next_step=step + 1,
                observations=observations,
                latest_evaluator=feedback,
            )
            return observation, feedback, True

        capability_id = str(pending_action.get("capability_id") or "")
        capability = next(
            (item for item in capabilities if item.capability_id == capability_id),
            None,
        )
        cleanup_required = bool(
            capability and capability.effect_class != EffectClass.READ_ONLY
        )
        self._append_event(
            run_id,
            RunEventType.TOOL_FAILED,
            {
                "action_id": action_id,
                "call_id": call_id,
                "capability_id": capability_id,
                "observation_id": f"obs-{run_id}-{step}-recovery",
                "summary": "process stopped after tool start; outcome must be read back",
            },
            actor="platform",
            idempotency_key=f"tool-recovery:{action_id}",
        )
        observation = Observation(
            observation_id=f"obs-{run_id}-{step}-recovery",
            run_id=run_id,
            step=step,
            kind="recovery_required",
            status="unknown",
            retryable=False,
            side_effect_possible=True,
            cleanup_required=cleanup_required,
            source_capability=capability_id,
            trust_level="platform",
            summary=(
                "A previous tool invocation has an unknown outcome. Do not replay it. "
                "Inspect the target state and clean up any effect before finishing."
            ),
            target=task.target,
            payload={"action_id": action_id, "call_id": call_id},
        )
        observations.append(observation)
        self._record_observation(
            run_id,
            step,
            observation,
            next_step=step + 1,
            observations=observations,
        )
        return observation, None, False

    def run(self, task: TaskSpec, *, run_id: str) -> KernelResult:  # noqa: PLR0912
        capabilities = self._capabilities_for_task(task)
        observations: list[Observation] = []
        latest_evaluator: EvaluatorFeedback | None = None
        pending_action: Mapping[str, Any] | None = None
        start_step = 0

        if self.event_store is not None:
            self.event_store.create_run(run_id, task)
            existing = self.event_store.events(run_id)
            for event in existing:
                if event.event_type == RunEventType.OBSERVATION_RECORDED:
                    raw = event.payload.get("observation")
                    if isinstance(raw, Mapping):
                        observations.append(Observation.model_validate(raw))
                elif event.event_type == RunEventType.EVALUATOR_FEEDBACK:
                    raw = event.payload.get("feedback")
                    if isinstance(raw, Mapping):
                        latest_evaluator = EvaluatorFeedback.model_validate(raw)
                elif event.event_type in {
                    RunEventType.RUN_FINISHED,
                    RunEventType.RUN_CANCELLED,
                }:
                    default_status = (
                        RunStatus.CANCELLED
                        if event.event_type == RunEventType.RUN_CANCELLED
                        else RunStatus.FAILED
                    )
                    status = RunStatus(str(event.payload.get("status") or default_status))
                    reason = TerminationReason(
                        str(
                            event.payload.get("reason")
                            or (
                                TerminationReason.CANCELLED.value
                                if status == RunStatus.CANCELLED
                                else TerminationReason.MODEL_FINISHED.value
                            )
                        )
                    )
                    return KernelResult(
                        run_id=run_id,
                        status=status,
                        reason=reason,
                        step=max((item.step for item in observations), default=0),
                        observations=tuple(observations),
                        answer=str(event.payload.get("answer") or ""),
                    )
            checkpoint = self.event_store.load_checkpoint(run_id)
            if checkpoint:
                if isinstance(checkpoint.state.get("next_step"), int):
                    start_step = int(checkpoint.state["next_step"])
                latest_evaluator = (
                    checkpoint.latest_evaluator_feedback or latest_evaluator
                )
                pending_action = checkpoint.pending_action
            elif observations:
                start_step = max(item.step for item in observations) + 1
            started = any(
                event.event_type == RunEventType.RUN_STARTED for event in existing
            )
            if started:
                resume_sequence = existing[-1].sequence if existing else 0
                self._append_event(
                    run_id,
                    RunEventType.RUN_RESUMED,
                    {"event_cursor": resume_sequence},
                    actor="operator",
                    idempotency_key=f"run-resumed:{resume_sequence}",
                )
            else:
                self._append_event(
                    run_id,
                    RunEventType.RUN_STARTED,
                    {"task_id": task.task_id},
                    actor="platform",
                    idempotency_key="run-started",
                )
            self.event_store.set_run_status(run_id, RunStatus.RUNNING)
        else:
            previous = self.checkpoint.load(run_id) or {}
            start_step = int(previous.get("step") or 0)
            raw_evaluator = previous.get("latest_evaluator_feedback")
            if isinstance(raw_evaluator, Mapping):
                latest_evaluator = EvaluatorFeedback.model_validate(raw_evaluator)
            raw_pending = previous.get("pending_action")
            if isinstance(raw_pending, Mapping):
                pending_action = raw_pending
            if isinstance(previous.get("terminal"), Mapping):
                terminal = previous["terminal"]
                return KernelResult(
                    run_id=run_id,
                    status=RunStatus(str(terminal.get("status") or "failed")),
                    reason=TerminationReason(
                        str(terminal.get("reason") or "model_finished")
                    ),
                    step=max(start_step - 1, 0),
                    observations=tuple(observations),
                )

        if pending_action:
            _, latest_evaluator, pause_after_recovery = self._recover_pending_action(
                task=task,
                run_id=run_id,
                pending_action=pending_action,
                observations=observations,
                capabilities=capabilities,
            )
            start_step = max(
                start_step, int(pending_action.get("step") or 0) + 1
            )
            if pause_after_recovery:
                return self._pause(
                    task=task,
                    run_id=run_id,
                    step=start_step - 1,
                    reason=TerminationReason.EVALUATOR_PENDING,
                    observations=observations,
                    latest_evaluator=latest_evaluator,
                )

        for step in range(start_step, self.max_steps):
            context = self._context(
                task,
                run_id,
                step,
                observations,
                capabilities,
                latest_evaluator,
            )
            try:
                action = self.model.decide(context, capabilities)
            except Exception as exc:  # noqa: BLE001
                observation = Observation(
                    observation_id=f"obs-{run_id}-{step}-provider",
                    run_id=run_id,
                    step=step,
                    kind="provider_error",
                    status="error",
                    error_code=ActionErrorCode.PROVIDER_ERROR,
                    source_capability="model",
                    trust_level="model",
                    summary=f"{type(exc).__name__}: {exc}",
                )
                observations.append(observation)
                self._record_observation(
                    run_id,
                    step,
                    observation,
                    next_step=step + 1,
                    observations=observations,
                )
                return self._terminal(
                    task=task,
                    run_id=run_id,
                    status=RunStatus.FAILED,
                    reason=TerminationReason.PROVIDER_FAILED,
                    step=step,
                    observations=observations,
                )

            action_id = _action_id(run_id, step, action)
            self._append_event(
                run_id,
                RunEventType.MODEL_DECISION,
                {
                    "action": action.model_dump(mode="json"),
                    "action_id": action_id,
                },
                actor="model",
                idempotency_key=f"model:{run_id}:{step}",
            )
            available_ids = {item.capability_id for item in capabilities}
            rejected = action.kind == ActionKind.TOOL and action.tool_id not in available_ids
            pending = None
            if action.kind == ActionKind.TOOL:
                pending = {
                    "kind": "tool",
                    "step": step,
                    "action_id": action_id,
                    "call_id": f"tool-{action_id}",
                    "capability_id": action.tool_id,
                    "action": action.model_dump(mode="json"),
                }
            elif action.kind == ActionKind.SUBMIT_SOLUTION:
                pending = {
                    "kind": "evaluator_submission",
                    "step": step,
                    "action_id": action_id,
                    "action": action.model_dump(mode="json"),
                }
            self._append_event(
                run_id,
                RunEventType.ACTION_REJECTED if rejected else RunEventType.ACTION_ACCEPTED,
                {
                    "action_id": action_id,
                    "kind": action.kind.value,
                    "summary": (
                        "capability is not enabled for this task"
                        if rejected
                        else f"accepted {action.kind.value} action"
                    ),
                },
                actor="platform",
                idempotency_key=f"action:{action_id}",
                checkpoint=(
                    self._checkpoint(
                        run_id=run_id,
                        observations=observations,
                        next_step=step,
                        latest_evaluator=latest_evaluator,
                        pending_action=pending,
                    )
                    if pending
                    else None
                ),
            )

            if action.kind == ActionKind.FINISH:
                outcome = outcome_contract_for_task(task)
                if outcome.evaluator_required:
                    observation = Observation(
                        observation_id=f"obs-{run_id}-{step}-evaluator-required",
                        run_id=run_id,
                        step=step,
                        kind="completion_blocked",
                        status="blocked",
                        source_capability="evaluator",
                        trust_level="platform",
                        summary=(
                            "This outcome succeeds only after an official evaluator "
                            "accepts a submitted solution."
                        ),
                    )
                    observations.append(observation)
                    self._record_observation(
                        run_id,
                        step,
                        observation,
                        next_step=step + 1,
                        observations=observations,
                        latest_evaluator=latest_evaluator,
                    )
                    continue
                if (
                    outcome.cleanup_required
                    and self._mutation_state(observations).get("pending")
                ):
                    observation = Observation(
                        observation_id=f"obs-{run_id}-{step}-cleanup-required",
                        run_id=run_id,
                        step=step,
                        kind="cleanup_required",
                        status="blocked",
                        cleanup_required=False,
                        source_capability="platform",
                        trust_level="platform",
                        summary=(
                            "Side effects remain unverified. Inspect and restore "
                            "the target before finishing."
                        ),
                    )
                    observations.append(observation)
                    self._record_observation(
                        run_id,
                        step,
                        observation,
                        next_step=step + 1,
                        observations=observations,
                        latest_evaluator=latest_evaluator,
                    )
                    continue
                if self.verifier is None:
                    return self._terminal(
                        task=task,
                        run_id=run_id,
                        status=RunStatus.PARTIAL,
                        reason=TerminationReason.MODEL_FINISHED,
                        step=step,
                        observations=observations,
                        latest_evaluator=latest_evaluator,
                    )
                try:
                    verification = self.verifier.verify(
                        task, action, tuple(observations)
                    )
                except Exception as exc:  # noqa: BLE001
                    observation = Observation(
                        observation_id=f"obs-{run_id}-{step}-verifier",
                        run_id=run_id,
                        step=step,
                        kind="verification_error",
                        status="error",
                        error_code=ActionErrorCode.PROVIDER_ERROR,
                        source_capability="verifier",
                        trust_level="platform",
                        summary=f"{type(exc).__name__}: {exc}",
                    )
                    observations.append(observation)
                    self._record_observation(
                        run_id,
                        step,
                        observation,
                        next_step=step + 1,
                        observations=observations,
                        latest_evaluator=latest_evaluator,
                    )
                    continue
                if verification.status == "accepted":
                    return self._terminal(
                        task=task,
                        run_id=run_id,
                        status=RunStatus.SUCCEEDED,
                        reason=TerminationReason.OBJECTIVE_VERIFIED,
                        step=step,
                        observations=observations,
                        latest_evaluator=latest_evaluator,
                    )
                if verification.status == "pending":
                    return self._pause(
                        task=task,
                        run_id=run_id,
                        step=step,
                        reason=TerminationReason.VERIFICATION_PENDING,
                        observations=observations,
                        latest_evaluator=latest_evaluator,
                    )
                observation = Observation(
                    observation_id=f"obs-{run_id}-{step}-verification",
                    run_id=run_id,
                    step=step,
                    kind="verification",
                    status="error",
                    source_capability="verifier",
                    trust_level="platform",
                    summary=verification.message,
                    payload={"evidence_refs": list(verification.evidence_refs)},
                )
                observations.append(observation)
                self._record_observation(
                    run_id,
                    step,
                    observation,
                    next_step=step + 1,
                    observations=observations,
                    latest_evaluator=latest_evaluator,
                )
                continue

            if action.kind == ActionKind.ASK:
                return self._pause(
                    task=task,
                    run_id=run_id,
                    step=step,
                    reason=TerminationReason.AWAITING_USER,
                    observations=observations,
                    latest_evaluator=latest_evaluator,
                )

            if action.kind == ActionKind.SUBMIT_SOLUTION:
                if self.evaluator is None:
                    latest_evaluator = EvaluatorFeedback(
                        status="unreachable",
                        message="no evaluator configured",
                    )
                else:
                    try:
                        latest_evaluator = self.evaluator.submit(
                            task, action, tuple(observations)
                        )
                    except Exception as exc:  # noqa: BLE001
                        latest_evaluator = EvaluatorFeedback(
                            status="unreachable",
                            message=f"{type(exc).__name__}: {exc}",
                        )
                self._append_event(
                    run_id,
                    RunEventType.EVALUATOR_FEEDBACK,
                    {
                        "feedback": latest_evaluator.model_dump(mode="json"),
                        "summary": latest_evaluator.message,
                    },
                    actor="evaluator",
                    idempotency_key=f"evaluator:{run_id}:{step}",
                )
                observation = Observation(
                    observation_id=f"obs-{run_id}-{step}-evaluator",
                    run_id=run_id,
                    step=step,
                    kind="evaluator",
                    status=(
                        "ok"
                        if latest_evaluator.status == "accepted"
                        else "pending"
                        if latest_evaluator.status == "pending"
                        else "error"
                    ),
                    error_code=(
                        ActionErrorCode.EVALUATOR_REJECTED
                        if latest_evaluator.status == "rejected"
                        else None
                    ),
                    source_capability="evaluator",
                    trust_level="operator",
                    summary=latest_evaluator.message,
                    payload={
                        "accepted": latest_evaluator.status == "accepted",
                        "submission_id": latest_evaluator.submission_id,
                        "score": latest_evaluator.score,
                    },
                )
                observations.append(observation)
                self._record_observation(
                    run_id,
                    step,
                    observation,
                    next_step=step + 1,
                    observations=observations,
                    latest_evaluator=latest_evaluator,
                )
                if latest_evaluator.status == "accepted":
                    return self._terminal(
                        task=task,
                        run_id=run_id,
                        status=RunStatus.SUCCEEDED,
                        reason=TerminationReason.EVALUATOR_ACCEPTED,
                        step=step,
                        observations=observations,
                        answer=action.solution,
                        latest_evaluator=latest_evaluator,
                    )
                if latest_evaluator.status == "pending":
                    return self._pause(
                        task=task,
                        run_id=run_id,
                        step=step,
                        reason=TerminationReason.EVALUATOR_PENDING,
                        observations=observations,
                        latest_evaluator=latest_evaluator,
                    )
                continue

            if action.kind == ActionKind.OBSERVATION:
                observation = Observation(
                    observation_id=f"obs-{run_id}-{step}-model",
                    run_id=run_id,
                    step=step,
                    kind="model_observation",
                    status="ok",
                    source_capability="",
                    trust_level="model",
                    summary=action.observation,
                    payload={"evidence_ref_ids": list(action.evidence_refs)},
                )
                observations.append(observation)
                self._record_observation(
                    run_id,
                    step,
                    observation,
                    next_step=step + 1,
                    observations=observations,
                    latest_evaluator=latest_evaluator,
                )
                continue

            if action.kind == ActionKind.TOOL:
                if rejected:
                    observation = Observation(
                        observation_id=f"obs-{run_id}-{step}-capability",
                        run_id=run_id,
                        step=step,
                        kind="capability_error",
                        status="blocked",
                        error_code=ActionErrorCode.CAPABILITY_UNAVAILABLE,
                        source_capability=action.tool_id,
                        trust_level="capability",
                        summary="capability is not enabled for this task",
                    )
                    observations.append(observation)
                    self._record_observation(
                        run_id,
                        step,
                        observation,
                        next_step=step + 1,
                        observations=observations,
                        latest_evaluator=latest_evaluator,
                    )
                    continue
                assert pending is not None
                self._append_event(
                    run_id,
                    RunEventType.TOOL_STARTED,
                    {
                        "action_id": action_id,
                        "call_id": pending["call_id"],
                        "capability_id": action.tool_id,
                        "provider": self.provider_identity,
                        "summary": "tool invocation started",
                    },
                    actor="capability",
                    idempotency_key=f"tool-start:{action_id}",
                    checkpoint=self._checkpoint(
                        run_id=run_id,
                        observations=observations,
                        next_step=step,
                        latest_evaluator=latest_evaluator,
                        pending_action=pending,
                    ),
                )
                try:
                    observation = self.tools.execute(run_id, step, action, task)
                    tool_event = RunEventType.TOOL_COMPLETED
                except Exception as exc:  # noqa: BLE001
                    observation = Observation(
                        observation_id=f"obs-{run_id}-{step}-tool-error",
                        run_id=run_id,
                        step=step,
                        kind="tool_error",
                        status="error",
                        error_code=ActionErrorCode.TOOL_CRASHED,
                        source_capability=action.tool_id,
                        trust_level="capability",
                        summary=f"{type(exc).__name__}: {exc}",
                    )
                    tool_event = RunEventType.TOOL_FAILED
                self._append_event(
                    run_id,
                    tool_event,
                    {
                        "action_id": action_id,
                        "call_id": pending["call_id"],
                        "capability_id": action.tool_id,
                        "observation_id": observation.observation_id,
                        "summary": observation.summary,
                    },
                    actor="capability",
                    idempotency_key=f"tool-finish:{action_id}",
                )
                observations.append(observation)
                self._record_observation(
                    run_id,
                    step,
                    observation,
                    next_step=step + 1,
                    observations=observations,
                    latest_evaluator=latest_evaluator,
                )
                continue

        return self._terminal(
            task=task,
            run_id=run_id,
            status=RunStatus.PARTIAL,
            reason=TerminationReason.BUDGET_EXHAUSTED,
            step=self.max_steps,
            observations=observations,
            latest_evaluator=latest_evaluator,
        )

