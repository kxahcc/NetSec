"""Pure Run-event projection for Runtime V3 harness metrics and gates."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from netsec_runtime_v3_contracts import (
    STEADY_STATE_CACHE_HIT_FLOOR,
    HarnessCacheMetrics,
    HarnessContextMetrics,
    HarnessDelegationMetrics,
    HarnessMemoryMetrics,
    HarnessMetricComparison,
    HarnessMetricGate,
    HarnessMetricGateStatus,
    HarnessMetricsReport,
    HarnessMetricsStatus,
    HarnessRecoveryMetrics,
    RunEvent,
    RunEventType,
    TaskSpec,
)

from agent.harness.harness_context_metrics import ContextState
from agent.harness.harness_execution_metrics import DelegationState, RecoveryState
from agent.harness.harness_latency_metrics import ToolLatencyState
from agent.harness.harness_usage_metrics import UsageAccumulator


def _gate(
    gate_id: str,
    *,
    observed: float | None,
    threshold: float,
    comparison: HarnessMetricComparison,
    sample_count: int,
    summary: str,
    not_applicable: bool = False,
) -> HarnessMetricGate:
    if not_applicable:
        return HarnessMetricGate(
            gate_id=gate_id,
            status=HarnessMetricGateStatus.NOT_APPLICABLE,
            comparison=comparison,
            threshold=threshold,
            sample_count=sample_count,
            summary=summary,
        )
    if observed is None or sample_count <= 0:
        return HarnessMetricGate(
            gate_id=gate_id,
            status=HarnessMetricGateStatus.NOT_MEASURED,
            comparison=comparison,
            threshold=threshold,
            summary=summary,
        )
    passed = (
        observed >= threshold - 1e-12
        if comparison is HarnessMetricComparison.GTE
        else observed <= threshold + 1e-12
        if comparison is HarnessMetricComparison.LTE
        else abs(observed - threshold) <= 1e-12
    )
    return HarnessMetricGate(
        gate_id=gate_id,
        status=HarnessMetricGateStatus.PASSED
        if passed
        else HarnessMetricGateStatus.FAILED,
        comparison=comparison,
        observed=round(observed, 6),
        threshold=threshold,
        sample_count=sample_count,
        summary=summary,
    )


def _context_coverage_gate(context: HarnessContextMetrics) -> HarnessMetricGate:
    gate_id = "context_sample_coverage"
    comparison = HarnessMetricComparison.EQ
    threshold = 1.0
    summary = "every model decision must carry one valid bounded context sample"
    if context.model_decisions <= 0:
        return HarnessMetricGate(
            gate_id=gate_id,
            status=HarnessMetricGateStatus.NOT_APPLICABLE,
            comparison=comparison,
            threshold=threshold,
            summary=summary,
        )
    complete = (
        context.missing_samples == 0
        and context.malformed_samples == 0
        and context.samples == context.model_decisions
    )
    return HarnessMetricGate(
        gate_id=gate_id,
        status=(
            HarnessMetricGateStatus.PASSED
            if complete
            else HarnessMetricGateStatus.NOT_MEASURED
        ),
        comparison=comparison,
        observed=round(context.samples / context.model_decisions, 6),
        threshold=threshold,
        sample_count=context.model_decisions,
        summary=summary,
    )


def _gates(
    cache: HarnessCacheMetrics,
    context: HarnessContextMetrics,
    delegation: HarnessDelegationMetrics,
    memory: HarnessMemoryMetrics,
    recovery: HarnessRecoveryMetrics,
) -> tuple[HarnessMetricGate, ...]:
    return (
        _gate(
            "steady_state_cache_hit_rate",
            observed=cache.steady_state_cache_hit_rate,
            threshold=STEADY_STATE_CACHE_HIT_FLOOR,
            comparison=HarnessMetricComparison.GTE,
            sample_count=cache.steady_state_samples,
            summary="steady-state agent prompt cache reuse must meet the 90% floor",
        ),
        _context_coverage_gate(context),
        _gate(
            "stable_prefix_changes",
            observed=float(context.stable_prefix_changes),
            threshold=0.0,
            comparison=HarnessMetricComparison.EQ,
            sample_count=context.samples,
            summary="stable prefix hashes must not change within an AgentInstance",
        ),
        _gate(
            "memory_scope_violations",
            observed=float(memory.scope_violation_count),
            threshold=0.0,
            comparison=HarnessMetricComparison.EQ,
            sample_count=memory.recall_samples,
            summary="memory recall samples must contain zero cross-scope records",
        ),
        _gate(
            "delegation_result_contract",
            observed=float(delegation.malformed_results),
            threshold=0.0,
            comparison=HarnessMetricComparison.EQ,
            sample_count=delegation.requests,
            summary="delegation results must use typed terminal status values",
            not_applicable=delegation.requests == 0,
        ),
        _gate(
            "recovered_pending_action_replays",
            observed=float(recovery.replayed_pending_action_count),
            threshold=0.0,
            comparison=HarnessMetricComparison.EQ,
            sample_count=recovery.resume_count + recovery.recovery_count,
            summary="recovery must not replay a pending mutating action",
            not_applicable=recovery.resume_count == 0 and recovery.recovery_count == 0,
        ),
    )


def project_harness_metrics(
    events: Sequence[RunEvent],
    task: TaskSpec,
) -> HarnessMetricsReport:
    """Project metrics from one ordered Run event snapshot without side effects."""

    usage = UsageAccumulator(task)
    context = ContextState()
    delegation = DelegationState()
    recovery = RecoveryState()
    tool_latency = ToolLatencyState()
    for event in events:
        event_type = event.event_type
        payload = event.payload
        tool_latency.observe_event(event)
        if event_type is RunEventType.MODEL_DECISION:
            action = payload.get("action")
            if isinstance(action, Mapping):
                delegation.observe_request(action)
            invocation = bool(payload.get("model_invocation", True))
            raw_sample = payload.get("context_sample")
            stream = ""
            if isinstance(raw_sample, Mapping):
                stream = str(raw_sample.get("agent_instance_id") or "")
            stream = stream or str(
                payload.get("agent_instance_id")
                or task.agent_instance_id
                or f"{event.run_id}-root"
            )
            prompt = usage.record(
                payload.get("usage"),
                count_model_call=invocation,
                agent_invocation=invocation,
                agent_stream=stream,
            )
            context.observe_decision(payload, prompt)
        elif event_type is RunEventType.VERDICT_RECORDED:
            verdict_usage = payload.get("usage")
            if isinstance(verdict_usage, Mapping) and (
                bool(verdict_usage)
                or payload.get("model_invocation") is True
            ):
                usage.record(verdict_usage, count_model_call=True)
        elif event_type in {RunEventType.RUN_FINISHED, RunEventType.RUN_CANCELLED}:
            verifier_usage = payload.get("verifier_usage")
            if isinstance(verifier_usage, Mapping) and verifier_usage:
                usage.record(verifier_usage, count_model_call=True)
            recovery.observe_event(event)
        elif event_type is RunEventType.OBSERVATION_RECORDED:
            raw = payload.get("observation")
            if isinstance(raw, Mapping):
                observation_payload = raw.get("payload")
                if isinstance(observation_payload, Mapping) and isinstance(
                    observation_payload.get("usage"), Mapping
                ):
                    usage.record(
                        observation_payload.get("usage"), count_model_call=True
                    )
                delegation.observe_observation(raw)
                recovery.observe_observation(raw)
        elif event_type is RunEventType.CONTEXT_COMPACTED:
            context.observe_compaction(payload)
        elif event_type is RunEventType.ACTION_REJECTED:
            delegation.observe_rejected(payload)
        else:
            recovery.observe_event(event)

    model_usage = usage.model_metrics()
    cache = usage.cache_metrics()
    context_metrics = context.context_metrics(task)
    active_tools = context.active_tool_metrics()
    latency_metrics = tool_latency.metrics()
    delegation_metrics = delegation.metrics()
    memory_metrics = context.memory_metrics(task)
    recovery_metrics = recovery.metrics()
    gates = _gates(
        cache,
        context_metrics,
        delegation_metrics,
        memory_metrics,
        recovery_metrics,
    )
    statuses = {gate.status for gate in gates}
    status = (
        HarnessMetricsStatus.FAILED
        if HarnessMetricGateStatus.FAILED in statuses
        else HarnessMetricsStatus.INCOMPLETE
        if HarnessMetricGateStatus.NOT_MEASURED in statuses
        else HarnessMetricsStatus.PASSED
    )
    return HarnessMetricsReport(
        status=status,
        model_usage=model_usage,
        cache=cache,
        context=context_metrics,
        active_tools=active_tools,
        tool_latency=latency_metrics,
        delegation=delegation_metrics,
        memory=memory_metrics,
        recovery=recovery_metrics,
        gates=gates,
    )
