from __future__ import annotations

import hashlib
import json
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from netsec_runtime_v3_contracts import (
    ActionErrorCode,
    ActionKind,
    CancelTaskIntent,
    EffectClass,
    FailTaskIntent,
    Observation,
    RecordTaskFact,
    RecordTaskWorkerTrace,
    ReconcileTargetGeneration,
    ReconcileTaskLeaseBudget,
    RevokeTaskLease,
    RunStatus,
    TaskEffectClass,
    TaskFactTrustLevel,
    TaskIntentStatus,
    TaskLeaseStatus,
    TaskLeaseWriteback,
    TaskReservationStatus,
    TaskSpec,
    TerminationReason,
    YieldTaskIntent,
)

from agent.harness.task_solving_models import (
    LeasedTaskIntent,
    TaskWorkerProjection,
    WorkerExecutionResult,
)
from agent.harness.context import redact_model_context_text
from agent.harness.task_solving_runtime import (
    LeaseHeartbeat,
    SerializedEvaluatorPort,
    SerializedJudgePort,
    SerializedVerifierPort,
    SharedProviderGate,
    TaskSolvingControlState,
    WorkerModelProxy,
)
from agent.kernel.capability_policy import resolve_effect_class
from agent.kernel.errors import DeadlineExceededError, ProviderUnavailableError
from agent.verification.evidence import EvidenceLedger
from agent.runtime.task_board_errors import (
    TaskSolvingError,
)


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _bounded(value: str, limit: int) -> str:
    text = str(value or "").strip()
    return text if len(text) <= limit else text[: max(0, limit - 3)] + "..."


def _task_scope_targets(task: TaskSpec) -> tuple[str, ...]:
    raw = task.metadata.get("scope_targets")
    values = [task.target, *task.resource_scope_targets]
    if isinstance(raw, (list, tuple)):
        values.extend(str(item) for item in raw)
    return tuple(
        dict.fromkeys(item.strip() for item in values if str(item or "").strip())
    )


def build_worker_task(
    parent_task: TaskSpec,
    leased: LeasedTaskIntent,
    *,
    run_id: str,
    parent_instance_id: str,
) -> TaskSpec:
    intent = leased.intent
    metadata = dict(parent_task.metadata)
    metadata.pop("task_solving", None)
    metadata["require_user_reports"] = False
    metadata["trace_correlation"] = {
        "intent_id": intent.intent_id,
        "lease_id": leased.lease.lease_id,
        "fencing_token": leased.lease.fencing_token,
        "target_generation": leased.lease.target_generation,
    }
    parent_scope = _task_scope_targets(parent_task)
    if intent.target and parent_scope:
        narrowed_scope = (intent.target,)
    else:
        narrowed_scope = parent_scope
    if "scope_targets" in metadata:
        metadata["scope_targets"] = list(narrowed_scope)
    objective = (
        "Parent objective:\n"
        + _bounded(parent_task.objective, 18000)
        + "\n\nCurrent intent:\n"
        + _bounded(intent.title, 300)
        + "\nHypothesis:\n"
        + _bounded(intent.hypothesis, 5000)
        + "\n\nWork only on this intent within the authorized scope and current "
        "target generation. Record evidence-bound observations, stop optional "
        "exploration when the intent is resolved or disproved, and preserve any "
        "unresolved questions in the final finish action."
    )
    allowed = tuple(
        action
        for action in parent_task.allowed_actions
        if action not in {ActionKind.DELEGATE, ActionKind.ASK}
    )
    worker_task_id = (
        f"{parent_task.task_id[:110]}:{intent.intent_id[:40]}:{leased.lease.attempt}"
    )[:200]
    return parent_task.model_copy(
        update={
            "task_id": worker_task_id,
            "objective": objective,
            "target": intent.target or parent_task.target,
            "resource_scope_targets": narrowed_scope,
            "allowed_actions": allowed,
            "agent_instance_id": leased.worker_instance_id,
            "parent_agent_instance_id": parent_instance_id,
            "delegation_depth": min(4, parent_task.delegation_depth + 1),
            "metadata": metadata,
        }
    )


def build_worker_projection(
    board,
    *,
    run_id: str,
    intent_id: str,
    config,
) -> TaskWorkerProjection:
    snapshot = board.snapshot(run_id)
    intent = next(
        (item for item in snapshot.intents if item.intent_id == intent_id),
        None,
    )
    if intent is None:
        return TaskWorkerProjection()
    generation = intent.target_generation
    visible_facts = [
        fact
        for fact in snapshot.facts
        if not fact.stale
        and fact.target_generation == generation
        and (not fact.target or fact.target == intent.target)
        and fact.trust_level
        in {
            TaskFactTrustLevel.OBSERVED_FACT,
            TaskFactTrustLevel.DERIVED_FACT,
        }
        and fact.summary.strip()
    ]
    visible_facts.sort(key=lambda item: (-item.created_sequence, item.fact_id))
    visible_facts = visible_facts[: config.worker_projection_max_facts]
    visible_facts.reverse()
    verified_facts = tuple(_bounded(fact.summary, 500) for fact in visible_facts)
    artifact_pointers: list[dict[str, Any]] = []
    seen_artifacts: set[str] = set()
    for fact in reversed(visible_facts):
        for raw_ref in fact.artifact_refs:
            artifact_ref = str(raw_ref or "").strip()
            if not artifact_ref or artifact_ref in seen_artifacts:
                continue
            seen_artifacts.add(artifact_ref)
            artifact_pointers.append(
                {
                    "kind": _bounded(fact.kind, 120),
                    "target": redact_model_context_text(
                        _bounded(fact.target, 160)
                    ),
                    "summary": redact_model_context_text(
                        _bounded(fact.summary, 160)
                    ),
                    "artifact_available": True,
                    "artifact_ref": artifact_ref,
                }
            )
            if len(artifact_pointers) >= 12:
                break
        if len(artifact_pointers) >= 12:
            break

    negative_facts = sorted(
        (
            fact
            for fact in snapshot.facts
            if not fact.stale
            and fact.target_generation == generation
            and fact.trust_level is TaskFactTrustLevel.NEGATIVE_FACT
            and fact.summary.strip()
        ),
        key=lambda item: (-item.created_sequence, item.fact_id),
    )[:2]
    hints = sorted(
        (
            hint
            for hint in snapshot.hints
            if hint.drained_at is None
            and (hint.scope == "run" or hint.intent_id in {"", intent_id})
            and hint.target_generation == generation
        ),
        key=lambda item: (-item.created_sequence, item.hint_id),
    )
    hints = list(reversed(hints[: config.worker_projection_max_hints]))
    traces = sorted(
        (trace for trace in snapshot.worker_traces if trace.intent_id != intent_id),
        key=lambda item: (-item.created_sequence, item.trace_id),
    )[: config.worker_projection_max_traces]
    traces.reverse()

    guidance: list[str] = [
        (
            f"Target generation {generation} is current. Rely only on "
            "current-generation evidence; do not reuse endpoints or facts "
            "from retired generations."
        )
    ]
    for constraint in (snapshot.goals[0].constraints if snapshot.goals else ())[:6]:
        guidance.append(f"Constraint: {_bounded(constraint.statement, 400)}")
    for hint in hints:
        guidance.append(
            f"Task guidance ({_bounded(hint.source, 40)}): "
            f"{_bounded(hint.message, 1000)}"
        )
    for fact in negative_facts:
        guidance.append(
            f"Evidence-bound negative result: {_bounded(fact.summary, 500)}"
        )
    open_requirements: list[str] = []
    for trace in traces:
        guidance.append(f"Recent outcome: {_bounded(trace.summary, 700)}")
        for unresolved in trace.unresolved_questions[:4]:
            open_requirements.append(_bounded(unresolved, 240))
    for hint in hints[:4]:
        open_requirements.append(_bounded(hint.message, 240))
    return TaskWorkerProjection(
        guidance=tuple(guidance),
        verified_facts=verified_facts,
        open_requirements=tuple(dict.fromkeys(open_requirements)),
        artifact_pointers=tuple(artifact_pointers),
    )


class IntentProjectionContextBuilder:
    def __init__(
        self,
        *,
        base_builder,
        board,
        run_id: str,
        intent_id: str,
        config,
    ) -> None:
        self.base_builder = base_builder
        self.board = board
        self.run_id = run_id
        self.intent_id = intent_id
        self.config = config

    @property
    def memory_record_limit(self) -> int:
        return int(self.base_builder.memory_record_limit)

    def build(self, **kwargs):
        context = self.base_builder.build(**kwargs)
        projection = build_worker_projection(
            self.board,
            run_id=self.run_id,
            intent_id=self.intent_id,
            config=self.config,
        )
        workboard = context.workboard.model_copy(
            update={
                "verified_facts": projection.verified_facts,
                "open_requirements": projection.open_requirements,
            }
        )
        evidence_pointers: list[dict[str, Any]] = []
        seen_pointers: set[tuple[str, ...]] = set()
        for item in (*projection.artifact_pointers, *context.evidence_pointers):
            if not isinstance(item, dict):
                continue
            artifact_ref = str(item.get("artifact_ref") or "")
            identity = (
                ("artifact", artifact_ref)
                if artifact_ref
                else (
                    str(item.get("kind") or ""),
                    str(item.get("target") or ""),
                    str(item.get("summary") or ""),
                )
            )
            if identity in seen_pointers:
                continue
            seen_pointers.add(identity)
            evidence_pointers.append(dict(item))
        limit = max(
            1,
            int(getattr(self.base_builder, "evidence_pointer_limit", 24)),
        )
        evidence_pointers = evidence_pointers[:limit]
        workboard = workboard.model_copy(
            update={
                "evidence_pointer_count": len(evidence_pointers),
            }
        )
        guidance = (*context.guidance, *projection.guidance)
        if projection.artifact_pointers:
            guidance = (
                *guidance,
                (
                    "Persisted artifact_ref values from verified facts are "
                    "available in evidence_pointers. Pass an exact artifact_ref "
                    "unchanged to artifact.read; never invent one and never pass "
                    "a workspace path."
                ),
            )
        return context.model_copy(
            update={
                "guidance": guidance,
                "workboard": workboard,
                "evidence_pointers": tuple(evidence_pointers),
            }
        )


class TaskWorkerTools:
    """Refuse side effects that exceed the intent lease's effect class."""

    def __init__(
        self,
        *,
        tools: Any,
        capabilities: tuple[Any, ...],
        lease_effect_class: TaskEffectClass,
    ) -> None:
        self.tools = tools
        self.capabilities = {item.capability_id: item for item in capabilities}
        self.lease_effect_class = lease_effect_class

    def execute(
        self,
        run_id: str,
        step: int,
        action,
        task: TaskSpec,
    ) -> Observation:
        if (
            action.kind is ActionKind.TOOL
            and self.lease_effect_class is TaskEffectClass.READ_ONLY
        ):
            capability = self.capabilities.get(action.tool_id)
            if capability is None:
                return self.tools.execute(run_id, step, action, task)
            effect = resolve_effect_class(capability, action.arguments)
            if effect is not EffectClass.READ_ONLY:
                return Observation(
                    observation_id=f"obs-{run_id}-{step}-effect-blocked",
                    run_id=run_id,
                    step=step,
                    kind="policy_blocked",
                    status="blocked",
                    error_code=ActionErrorCode.POLICY_BLOCKED,
                    retryable=False,
                    budget_consumed=False,
                    source_capability=action.tool_id,
                    trust_level="platform",
                    summary=(
                        "The capability's authoritative effect exceeds this "
                        "intent's read-only lease; reclassify or serialize it "
                        "before execution."
                    ),
                )
        return self.tools.execute(run_id, step, action, task)

    def cleanup_runtime(self) -> None:
        return None

    def pending_mutations(self):
        return ()

    def __getattr__(self, name: str) -> Any:
        return getattr(self.tools, name)


class TaskWorkerRunner:
    def __init__(
        self,
        *,
        kernel,
        board,
        budget,
        config,
        gate: SharedProviderGate,
        parent_task: TaskSpec,
        parent_capabilities: tuple[Any, ...],
        run_id: str,
        parent_instance_id: str,
        run_lease,
        parent_control_check: Callable[[str, int], str | None] | None,
        control_state: TaskSolvingControlState,
    ) -> None:
        self.kernel = kernel
        self.board = board
        self.budget = budget
        self.config = config
        self.gate = gate
        self.parent_task = parent_task
        self.parent_capabilities = parent_capabilities
        self.run_id = run_id
        self.parent_instance_id = parent_instance_id
        self.run_lease = run_lease
        self.parent_control_check = parent_control_check
        self.control_state = control_state

    def execute(self, leased: LeasedTaskIntent) -> WorkerExecutionResult:
        started = time.monotonic()
        try:
            return self._execute_leased(leased, started=started)
        except Exception as exc:  # noqa: BLE001 - isolate one worker
            return self._failed_result(leased, started, exc)

    def _execute_leased(
        self,
        leased: LeasedTaskIntent,
        *,
        started: float,
    ) -> WorkerExecutionResult:
        from agent.harness.agent_instance_events import AgentInstanceEventStore
        from agent.kernel.kernel import AgentKernel

        worker_task = build_worker_task(
            self.parent_task,
            leased,
            run_id=self.run_id,
            parent_instance_id=self.parent_instance_id,
        )
        writeback = TaskLeaseWriteback(
            intent_id=leased.lease.intent_id,
            lease_id=leased.lease.lease_id,
            worker_instance_id=leased.worker_instance_id,
            fencing_token=leased.lease.fencing_token,
            target_generation=leased.lease.target_generation,
        )
        heartbeat = LeaseHeartbeat(
            board=self.board,
            run_id=self.run_id,
            writeback=writeback,
            ttl_seconds=self.config.lease_ttl_seconds,
            interval_seconds=self.config.lease_heartbeat_seconds,
        )
        per_intent_deadline = (
            time.monotonic() + leased.grant.wall_seconds
            if leased.grant.wall_seconds > 0
            else None
        )
        model_proxy = WorkerModelProxy(
            self.kernel.model,
            gate=self.gate,
            deadline=per_intent_deadline,
        )
        guarded_tools = TaskWorkerTools(
            tools=self.kernel.tools,
            capabilities=self.parent_capabilities,
            lease_effect_class=leased.lease.effective_effect_class,
        )
        evaluator_port = (
            SerializedEvaluatorPort(
                self.kernel.evaluator,
                gate=self.gate,
            )
            if self.kernel.evaluator is not None
            else None
        )
        verifier_port = (
            SerializedVerifierPort(
                self.kernel.verifier,
                gate=self.gate,
            )
            if self.kernel.verifier is not None
            else None
        )
        judge_port = (
            SerializedJudgePort(
                self.kernel.judge,
                gate=self.gate,
            )
            if self.kernel.judge is not None
            else None
        )
        child_store = AgentInstanceEventStore(
            parent_store=self.kernel.event_store,
            parent_run_id=self.run_id,
            agent_instance_id=leased.worker_instance_id,
            parent_agent_instance_id=self.parent_instance_id,
            lease=self.run_lease,
        )

        def control(_child_run_id: str, step: int) -> str | None:
            requested = self.control_state.requested()
            if requested is not None:
                return requested
            if heartbeat.lost.is_set():
                return "cancel"
            current_lease = self.board.task_lease(
                self.run_id,
                leased.lease.lease_id,
            )
            current_intent = self.board.task_intent(
                self.run_id,
                leased.intent.intent_id,
            )
            if (
                current_lease is None
                or current_lease.status is not TaskLeaseStatus.ACTIVE
                or current_intent is None
                or current_intent.status
                not in {
                    TaskIntentStatus.LEASED,
                    TaskIntentStatus.RUNNING,
                }
            ):
                return "cancel"
            current_generation = self.board.current_target_generation(
                self.run_id,
                leased.lease.target,
            )
            if current_generation != leased.lease.target_generation:
                try:
                    self.board.apply(
                        self.run_id,
                        ReconcileTargetGeneration(target=leased.lease.target),
                        actor="dispatcher",
                    )
                except TaskSolvingError:
                    pass
                return "cancel"
            if self.parent_control_check is not None:
                parent_requested = self.parent_control_check(
                    self.run_id,
                    step,
                )
                if parent_requested == "cancel":
                    self.control_state.request_cancel()
                    return "cancel"
                if parent_requested == "pause":
                    self.control_state.request_pause()
                    return "pause"
            return None

        worker_context_builder = IntentProjectionContextBuilder(
            base_builder=self.kernel.context_builder,
            board=self.board,
            run_id=self.run_id,
            intent_id=leased.intent.intent_id,
            config=self.config,
        )
        child_kernel = AgentKernel(
            model=model_proxy,
            tools=guarded_tools,
            capabilities=self.parent_capabilities,
            verifier=verifier_port,
            evaluator=evaluator_port,
            judge=judge_port,
            evidence_ledger=EvidenceLedger(),
            memory=self.kernel.memory,
            event_store=child_store,
            max_steps=leased.max_steps,
            provider_retry_limit=self.kernel.provider_retry_limit,
            control_check=control,
            context_builder=worker_context_builder,
            execution_budget=self.budget.ledger,
            delegation_port=None,
            terminal_cleanup=None,
        )
        try:
            with heartbeat:
                child_result = child_kernel.run(
                    worker_task,
                    run_id=leased.worker_instance_id,
                )
            elapsed = max(0, int(time.monotonic() - started))
            return WorkerExecutionResult(
                leased=leased,
                status=child_result.status,
                reason=child_result.reason,
                step=child_result.step,
                observations=child_result.observations,
                answer=child_result.answer,
                usage=self.budget.usage_for_worker(
                    leased.worker_instance_id,
                    wall_seconds=elapsed,
                ),
                elapsed_wall_seconds=elapsed,
                latest_evaluator=(
                    evaluator_port.last_feedback if evaluator_port is not None else None
                ),
            )
        except Exception as exc:  # noqa: BLE001 - isolate one worker
            return self._failed_result(leased, started, exc)

    def _failed_result(
        self,
        leased: LeasedTaskIntent,
        started: float,
        exc: Exception,
    ) -> WorkerExecutionResult:
        elapsed = max(0, int(time.monotonic() - started))
        reason = (
            TerminationReason.DEADLINE_EXCEEDED
            if isinstance(exc, (DeadlineExceededError, TimeoutError))
            else TerminationReason.PROVIDER_FAILED
            if isinstance(exc, (ProviderUnavailableError, ConnectionError))
            else TerminationReason.PLATFORM_FAILED
        )
        return WorkerExecutionResult(
            leased=leased,
            status=RunStatus.FAILED,
            reason=reason,
            step=0,
            observations=(),
            error=_bounded(str(exc), 2000),
            usage=self.budget.usage_for_worker(
                leased.worker_instance_id,
                wall_seconds=elapsed,
            ),
            elapsed_wall_seconds=elapsed,
            latest_evaluator=None,
        )


@dataclass(frozen=True)
class WorkerWriteback:
    terminal_status: TaskIntentStatus | None
    success_verified: bool
    fenced: bool = False


def persist_worker_outcome(
    *,
    board,
    run_id: str,
    config,
    result: WorkerExecutionResult,
) -> WorkerWriteback:
    leased = result.leased
    lease = board.task_lease(run_id, leased.lease.lease_id)
    success_verified = result.status is RunStatus.SUCCEEDED and result.reason in {
        TerminationReason.EVALUATOR_ACCEPTED,
        TerminationReason.OBJECTIVE_VERIFIED,
    }
    if lease is None:
        return WorkerWriteback(
            terminal_status=None,
            success_verified=success_verified,
            fenced=True,
        )
    if lease.status is not TaskLeaseStatus.ACTIVE:
        if lease.reservation_status is TaskReservationStatus.UNRECONCILED:
            try:
                board.apply(
                    run_id,
                    ReconcileTaskLeaseBudget(
                        lease_id=lease.lease_id,
                        reconciled_usage=result.usage,
                    ),
                    actor="platform",
                )
            except TaskSolvingError:
                pass
        return WorkerWriteback(
            terminal_status=None,
            success_verified=success_verified,
            fenced=True,
        )
    writeback = TaskLeaseWriteback(
        intent_id=lease.intent_id,
        lease_id=lease.lease_id,
        worker_instance_id=lease.worker_instance_id,
        fencing_token=lease.fencing_token,
        target_generation=lease.target_generation,
    )
    evidence_ids = tuple(
        dict.fromkeys(
            evidence.evidence_id
            for observation in result.observations
            for evidence in observation.evidence_refs
            if evidence.evidence_id
        )
    )
    artifact_refs = tuple(
        dict.fromkeys(
            artifact.artifact_id
            for observation in result.observations
            for artifact in observation.artifact_refs
            if artifact.artifact_id
        )
    )
    for observation in result.observations:
        observation_target = observation.target.strip()
        lease_target = lease.target.strip()
        if (
            observation.status != "ok"
            or observation.trust_level in {"model", "operator"}
            or not observation.evidence_refs
            or observation.source_capability == "evaluator"
            or (lease_target and observation_target != lease_target)
        ):
            continue
        try:
            board.apply(
                run_id,
                RecordTaskFact(
                    fact_id="fact-"
                    + _sha256(f"{run_id}|{observation.observation_id}")[:20],
                    intent_id=lease.intent_id,
                    trust_level=TaskFactTrustLevel.OBSERVED_FACT,
                    kind=observation.kind,
                    summary=_bounded(observation.summary, 4000),
                    normalized_value={
                        "status": observation.status,
                        "artifact_count": len(observation.artifact_refs),
                    },
                    target=observation.target or lease.target,
                    target_generation=lease.target_generation,
                    observation_id=observation.observation_id,
                    evidence_ids=tuple(
                        item.evidence_id
                        for item in observation.evidence_refs
                        if item.evidence_id
                    ),
                    artifact_refs=tuple(
                        item.artifact_id
                        for item in observation.artifact_refs
                        if item.artifact_id
                    ),
                    source_capability=(observation.source_capability or "worker"),
                    writeback=writeback,
                ),
                actor="worker",
            )
        except TaskSolvingError:
            return WorkerWriteback(
                terminal_status=None,
                success_verified=success_verified,
                fenced=True,
            )

    summary = result.answer or "\n".join(
        item.summary for item in result.observations[-3:] if item.summary
    )
    if not summary:
        summary = result.error or (
            f"Worker ended with {result.status.value}/{result.reason.value}."
        )
    summary = _bounded(summary, 4000)
    trace_digest = _sha256(
        json.dumps(
            {
                "lease_id": lease.lease_id,
                "status": result.status.value,
                "reason": result.reason.value,
                "summary": summary,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
    )
    trace_id = "trace-" + trace_digest[:24]
    unresolved = (
        ()
        if result.status is RunStatus.SUCCEEDED
        else (f"Worker outcome: {result.status.value}/{result.reason.value}.",)
    )
    try:
        board.apply(
            run_id,
            RecordTaskWorkerTrace(
                trace_id=trace_id,
                writeback=writeback,
                summary=summary,
                trace_sha256=trace_digest,
                tool_calls=result.usage.tool_calls,
                model_calls=max(0, result.step + 1),
                usage=result.usage,
                evidence_ids=evidence_ids,
                artifact_refs=artifact_refs,
                unresolved_questions=unresolved,
            ),
            actor="worker",
        )
    except TaskSolvingError:
        return WorkerWriteback(
            terminal_status=None,
            success_verified=success_verified,
            fenced=True,
        )

    try:
        if success_verified:
            board.apply(
                run_id,
                YieldTaskIntent(
                    writeback=writeback,
                    summary=summary,
                    reconciled_usage=result.usage,
                    unresolved_questions=(),
                ),
                actor="worker",
            )
            terminal = TaskIntentStatus.YIELDED
        elif result.status is RunStatus.CANCELLED:
            board.apply(
                run_id,
                CancelTaskIntent(
                    intent_id=lease.intent_id,
                    reason="worker cancelled",
                    reconciled_usage_by_lease={lease.lease_id: result.usage},
                ),
                actor="dispatcher",
            )
            terminal = TaskIntentStatus.CANCELLED
        elif result.status is RunStatus.PAUSED:
            board.apply(
                run_id,
                RevokeTaskLease(
                    lease_id=lease.lease_id,
                    reason="run paused",
                    reconciled_usage=result.usage,
                ),
                actor="dispatcher",
            )
            terminal = None
        elif result.status is RunStatus.FAILED:
            board.apply(
                run_id,
                FailTaskIntent(
                    writeback=writeback,
                    summary=summary,
                    reconciled_usage=result.usage,
                    unresolved_questions=unresolved,
                ),
                actor="worker",
            )
            terminal = TaskIntentStatus.FAILED
        else:
            board.apply(
                run_id,
                YieldTaskIntent(
                    writeback=writeback,
                    summary=summary,
                    reconciled_usage=result.usage,
                    unresolved_questions=unresolved,
                ),
                actor="worker",
            )
            terminal = TaskIntentStatus.YIELDED
        return WorkerWriteback(
            terminal_status=terminal,
            success_verified=success_verified,
        )
    except TaskSolvingError:
        return WorkerWriteback(
            terminal_status=None,
            success_verified=success_verified,
            fenced=True,
        )


__all__ = [
    "IntentProjectionContextBuilder",
    "TaskWorkerRunner",
    "TaskWorkerTools",
    "WorkerWriteback",
    "build_worker_projection",
    "build_worker_task",
    "persist_worker_outcome",
]
