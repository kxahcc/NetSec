"""Kernel-owned model-exchange trace context and failure mapping."""

from __future__ import annotations

from typing import Any, Mapping

from netsec_runtime_v3_contracts import (
    ActionErrorCode,
    AgentAction,
    CapabilityDescriptor,
    ModelVisibleContext,
    Observation,
    RunStatus,
    TaskSpec,
    TerminationReason,
    TraceInvocationContext,
)

from agent.kernel.errors import DeadlineExceededError, TraceCaptureError
from agent.kernel.execution_budget import (
    plan_auxiliary_model_call,
    record_model_context_usage,
)


class AuxiliaryModelTraceMixin:
    """Thin Kernel bridge for trace-aware auxiliary model calls."""

    def _plan_auxiliary_model_call(
        self,
        *,
        task: TaskSpec,
        run_id: str,
        step: int,
        observations: list[Observation],
        latest_evaluator: Any,
        planner: Any,
    ) -> Any:
        return plan_auxiliary_model_call(
            self,
            task=task,
            run_id=run_id,
            step=step,
            observations=observations,
            latest_evaluator=latest_evaluator,
            planner=planner,
        )


def model_trace_context(
    *,
    task: TaskSpec,
    run_id: str,
    event_store: Any | None,
    step: int,
    attempt: int,
    operation_id: str = "",
    role: str = "",
) -> TraceInvocationContext:
    trace_run_id = str(
        getattr(event_store, "parent_run_id", "") or run_id
    )
    correlation: dict[str, Any] = {}
    raw_correlation = task.metadata.get("trace_correlation")
    if isinstance(raw_correlation, Mapping):
        for key in (
            "campaign_id",
            "intent_id",
            "lease_id",
            "fencing_token",
            "target_generation",
        ):
            value = raw_correlation.get(key)
            if isinstance(value, (str, int)) and not isinstance(value, bool):
                correlation[key] = value
    return TraceInvocationContext(
        trace_id=f"run:{trace_run_id}",
        run_id=trace_run_id,
        project_id=str(task.metadata.get("project_id") or ""),
        work_session_id=str(
            task.metadata.get("work_session_id") or ""
        ),
        agent_instance_id=str(
            task.agent_instance_id or f"{trace_run_id}-root"
        ),
        parent_agent_instance_id=task.parent_agent_instance_id,
        operation_id=operation_id or f"agent.decide:{attempt}",
        step=step,
        attempt=attempt,
        role=role or (
            str(task.agent_profile.role)
            if task.agent_profile is not None
            else "main_agent"
        ),
        metadata=correlation,
    )


def _auxiliary_trace_context(
    *,
    task: TaskSpec,
    run_id: str,
    event_store: Any | None,
    step: int,
    operation_id: str,
    role: str,
) -> TraceInvocationContext:
    return model_trace_context(
        task=task,
        run_id=run_id,
        event_store=event_store,
        step=step,
        attempt=1,
        operation_id=operation_id,
        role=role,
    )


def verify_with_role_trace(
    verifier: Any,
    task: TaskSpec,
    action: AgentAction,
    observations: tuple[Any, ...],
    *,
    run_id: str,
    event_store: Any | None,
    step: int,
) -> Any:
    traced = getattr(verifier, "verify_traced", None)
    if not callable(traced):
        return verifier.verify(task, action, observations)
    return traced(
        task,
        action,
        observations,
        trace_context=_auxiliary_trace_context(
            task=task,
            run_id=run_id,
            event_store=event_store,
            step=step,
            operation_id="verifier.verify",
            role="verifier",
        ),
    )


def judge_with_role_trace(
    judge: Any,
    claim: Any,
    evidence: tuple[dict[str, Any], ...],
    *,
    task: TaskSpec,
    run_id: str,
    event_store: Any | None,
    step: int,
) -> Any:
    traced = getattr(judge, "judge_traced", None)
    if not callable(traced):
        return judge.judge(claim, evidence)
    return traced(
        claim,
        evidence,
        trace_context=_auxiliary_trace_context(
            task=task,
            run_id=run_id,
            event_store=event_store,
            step=step,
            operation_id="judge.decide",
            role="judge",
        ),
    )


def submit_with_role_trace(
    evaluator: Any,
    task: TaskSpec,
    action: AgentAction,
    observations: tuple[Any, ...],
    *,
    run_id: str,
    event_store: Any | None,
    step: int,
) -> Any:
    traced = getattr(evaluator, "submit_traced", None)
    if not callable(traced):
        return evaluator.submit(task, action, observations)
    return traced(
        task,
        action,
        observations,
        trace_context=_auxiliary_trace_context(
            task=task,
            run_id=run_id,
            event_store=event_store,
            step=step,
            operation_id="evaluator.submit",
            role="evaluator",
        ),
    )


def decide_model_traced(
    model: Any,
    context: ModelVisibleContext,
    capabilities: tuple[CapabilityDescriptor, ...],
    *,
    trace_context: TraceInvocationContext,
) -> AgentAction | Mapping[str, Any]:
    traced = getattr(model, "decide_traced", None)
    if callable(traced):
        return traced(
            context,
            capabilities,
            trace_context=trace_context,
        )
    return model.decide(context, capabilities)


def decide_model_with_trace(
    model: Any,
    context: ModelVisibleContext,
    capabilities: tuple[CapabilityDescriptor, ...],
    *,
    execution_budget: Any | None,
    task: TaskSpec,
    run_id: str,
    event_store: Any | None,
    step: int,
    attempt: int,
    prompt_samples: dict[str, int],
) -> AgentAction | Mapping[str, Any]:
    trace_context = model_trace_context(
        task=task,
        run_id=run_id,
        event_store=event_store,
        step=step,
        attempt=attempt,
    )
    try:
        return decide_model_traced(
            model,
            context,
            capabilities,
            trace_context=trace_context,
        )
    finally:
        record_model_context_usage(
            execution_budget,
            model,
            task=task,
            run_id=run_id,
            prompt_samples=prompt_samples,
        )


def finish_trace_capture_failure(
    kernel: Any,
    *,
    task: TaskSpec,
    run_id: str,
    step: int,
    capabilities: tuple[CapabilityDescriptor, ...],
    observations: list[Observation],
    latest_evaluator: Any,
    consecutive_protocol_failures: int,
    consecutive_provider_failures: int,
    error: TraceCaptureError,
) -> tuple[
    None,
    tuple[CapabilityDescriptor, ...],
    int,
    int,
    Any,
]:
    observation = Observation(
        observation_id=f"obs-{run_id}-{step}-trace-capture-error",
        run_id=run_id,
        step=step,
        kind="trace_capture_error",
        status="error",
        error_code=ActionErrorCode.TRACE_CAPTURE_FAILED,
        retryable=False,
        budget_consumed=False,
        source_capability="trace",
        trust_level="platform",
        summary=str(error) or "runtime trace capture failed",
    )
    observations.append(observation)
    kernel._record_observation(
        run_id,
        step,
        observation,
        next_step=step + 1,
        observations=observations,
        latest_evaluator=latest_evaluator,
    )
    return (
        None,
        capabilities,
        consecutive_protocol_failures,
        consecutive_provider_failures,
        kernel._terminal(
            task=task,
            run_id=run_id,
            status=RunStatus.FAILED,
            reason=TerminationReason.PLATFORM_FAILED,
            step=step,
            observations=observations,
            latest_evaluator=latest_evaluator,
        ),
    )


def finish_auxiliary_trace_capture(
    kernel: Any,
    task: TaskSpec,
    run_id: str,
    step: int,
    observations: list[Observation],
    latest_evaluator: Any,
    error: TraceCaptureError,
) -> Any:
    return finish_trace_capture_failure(
        kernel,
        task=task,
        run_id=run_id,
        step=step,
        capabilities=(),
        observations=observations,
        latest_evaluator=latest_evaluator,
        consecutive_protocol_failures=0,
        consecutive_provider_failures=0,
        error=error,
    )[-1]


def finish_model_deadline_failure(
    kernel: Any,
    *,
    task: TaskSpec,
    run_id: str,
    step: int,
    capabilities: tuple[CapabilityDescriptor, ...],
    observations: list[Observation],
    latest_evaluator: Any,
    consecutive_protocol_failures: int,
    consecutive_provider_failures: int,
    error: DeadlineExceededError,
) -> tuple[
    None,
    tuple[CapabilityDescriptor, ...],
    int,
    int,
    Any,
]:
    observation = Observation(
        observation_id=f"obs-{run_id}-{step}-deadline",
        run_id=run_id,
        step=step,
        kind="deadline_exceeded",
        status="error",
        error_code=ActionErrorCode.TIMEOUT,
        retryable=False,
        budget_consumed=False,
        source_capability="model",
        trust_level="platform",
        summary=str(error) or "operation deadline exceeded",
    )
    observations.append(observation)
    kernel._record_observation(
        run_id,
        step,
        observation,
        next_step=step + 1,
        observations=observations,
        latest_evaluator=latest_evaluator,
    )
    return (
        None,
        capabilities,
        consecutive_protocol_failures,
        consecutive_provider_failures,
        kernel._terminal(
            task=task,
            run_id=run_id,
            status=RunStatus.FAILED,
            reason=TerminationReason.DEADLINE_EXCEEDED,
            step=step,
            observations=observations,
            latest_evaluator=latest_evaluator,
        ),
    )


__all__ = [
    "AuxiliaryModelTraceMixin",
    "decide_model_traced",
    "decide_model_with_trace",
    "finish_auxiliary_trace_capture",
    "finish_model_deadline_failure",
    "finish_trace_capture_failure",
    "judge_with_role_trace",
    "model_trace_context",
    "submit_with_role_trace",
    "verify_with_role_trace",
]
