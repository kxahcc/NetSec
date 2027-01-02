"""Structured correlation metadata for existing tool lifecycle events."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from netsec_runtime_v3_contracts import (
    ActionErrorCode,
    AgentAction,
    CapabilityDescriptor,
    Observation,
    TaskSpec,
    ToolInvocation,
    ToolInvocationTrace,
)

from agent.kernel.action_cache import action_effect_class, tool_action_signature
from agent.verification.evidence_redaction import redact_evidence_text
from agent.verification.persisted_redaction import redact_action_for_persistence


def _trace_correlation(task: TaskSpec) -> dict[str, Any]:
    raw = task.metadata.get("trace_correlation")
    if not isinstance(raw, Mapping):
        return {}
    result: dict[str, Any] = {}
    for key in (
        "intent_id",
        "lease_id",
        "fencing_token",
        "target_generation",
    ):
        value = raw.get(key)
        if isinstance(value, (str, int)) and not isinstance(value, bool):
            result[key] = value
    return result


def _arguments(action: AgentAction) -> tuple[dict[str, Any], tuple[str, ...]]:
    redacted = redact_action_for_persistence(action)
    raw = redacted.get("arguments")
    arguments = dict(raw) if isinstance(raw, Mapping) else {}
    return arguments, tuple(sorted(str(key) for key in arguments))


def _bounded_summary(value: Any) -> str:
    return redact_evidence_text(
        str(value or ""),
        1000,
        preserve_flags=False,
    )


def _capability(
    capabilities: Sequence[CapabilityDescriptor],
    capability_id: str,
) -> CapabilityDescriptor | None:
    return next(
        (
            item
            for item in capabilities
            if item.capability_id == capability_id
        ),
        None,
    )


def _provider_name(value: Any) -> str:
    return str(getattr(value, "value", value) or "")[:240]


def _base_trace(
    *,
    task: TaskSpec,
    run_id: str,
    step: int,
    action: AgentAction,
    action_id: str,
    call_id: str,
    capabilities: Sequence[CapabilityDescriptor],
    budget_configured: bool,
    reused_cache: bool = False,
) -> ToolInvocationTrace:
    capability = _capability(capabilities, action.tool_id)
    arguments, argument_keys = _arguments(action)
    correlation = _trace_correlation(task)
    provider_chain = capability.provider_chain if capability is not None else ()
    return ToolInvocationTrace(
        trace_id=f"run:{run_id}",
        run_id=run_id,
        project_id=str(task.metadata.get("project_id") or ""),
        work_session_id=str(task.metadata.get("work_session_id") or ""),
        agent_instance_id=str(
            task.agent_instance_id or f"{run_id}-root"
        ),
        step=step,
        action_id=action_id,
        tool_call_id=call_id,
        capability_id=action.tool_id,
        provider=(
            _provider_name(provider_chain[0]) if provider_chain else ""
        ),
        provider_version=str(
            capability.metadata.get("version") or ""
        )[:160]
        if capability is not None
        else "",
        effect_class=action_effect_class(action, capabilities).value,
        target=str(
            action.arguments.get("target") or task.target or ""
        )[:4000],
        arguments_sha256=tool_action_signature(action),
        argument_keys=argument_keys,
        arguments=arguments,
        intent_id=str(correlation.get("intent_id") or "")[:240],
        lease_id=str(correlation.get("lease_id") or "")[:240],
        fencing_token=(
            int(correlation["fencing_token"])
            if isinstance(correlation.get("fencing_token"), int)
            and int(correlation["fencing_token"]) > 0
            else None
        ),
        target_generation=(
            int(correlation["target_generation"])
            if isinstance(correlation.get("target_generation"), int)
            and int(correlation["target_generation"]) > 0
            else None
        ),
        reused_cache=reused_cache,
        budget_decision="checked" if budget_configured else "not_configured",
        policy_decision="cache_suppressed" if reused_cache else "pending",
    )


def tool_started_payload(
    task: TaskSpec,
    run_id: str,
    step: int,
    action: AgentAction,
    action_id: str,
    call_id: str,
    capabilities: Sequence[CapabilityDescriptor],
    invocation: ToolInvocation,
    provider_identity: str,
    budget_configured: bool,
) -> dict[str, Any]:
    trace = _base_trace(
        task=task,
        run_id=run_id,
        step=step,
        action=action,
        action_id=action_id,
        call_id=call_id,
        capabilities=capabilities,
        budget_configured=budget_configured,
    ).model_copy(
        update={
            "started_at": invocation.started_at,
        }
    )
    return {
        "action_id": action_id,
        "call_id": call_id,
        "capability_id": action.tool_id,
        "provider": provider_identity,
        "invocation": invocation.model_dump(mode="json"),
        "summary": "tool invocation started",
        "trace_json": trace.model_dump_json(),
    }


def _outcome(observation: Observation) -> str:
    if observation.error_code is ActionErrorCode.TOOL_CRASHED:
        return "crashed"
    if observation.status == "ok":
        return "ok"
    if observation.status == "blocked":
        return "blocked"
    if observation.status == "pending":
        return "pending"
    if observation.status == "unknown":
        return "unknown"
    return "error"


def _cleanup_verified(observation: Observation) -> bool | None:
    raw = observation.payload.get("cleanup_verified")
    if isinstance(raw, bool):
        return raw
    state = str(observation.payload.get("cleanup_state") or "")
    if state == "cleanup_verified":
        return True
    if state in {"cleanup_pending", "cleanup_failed"}:
        return False
    return None


def _provider_attempts(observation: Observation) -> int | None:
    raw = observation.payload.get("provider_attempts")
    if isinstance(raw, bool) or not isinstance(raw, int):
        return None
    return max(0, raw - 1)


def tool_finished_payload(
    task: TaskSpec,
    run_id: str,
    step: int,
    action: AgentAction,
    action_id: str,
    call_id: str,
    capabilities: Sequence[CapabilityDescriptor],
    started: ToolInvocation,
    finished: ToolInvocation,
    observation: Observation,
    budget_configured: bool,
) -> dict[str, Any]:
    trace = _base_trace(
        task=task,
        run_id=run_id,
        step=step,
        action=action,
        action_id=action_id,
        call_id=call_id,
        capabilities=capabilities,
        budget_configured=budget_configured,
    )
    duration_ms = 0
    if finished.completed_at is not None:
        duration_ms = max(
            0,
            int(
                (
                    finished.completed_at - started.started_at
                ).total_seconds()
                * 1000
            ),
        )
    provider = str(
        observation.payload.get("capability_provider")
        or trace.provider
    )[:240]
    version = str(
        observation.payload.get("capability_version")
        or trace.provider_version
    )[:160]
    outcome = _outcome(observation)
    policy = (
        "blocked"
        if observation.error_code
        in {ActionErrorCode.POLICY_BLOCKED, ActionErrorCode.SCOPE_DENIED}
        else "allowed"
        if outcome == "ok"
        else "evaluated"
    )
    updated = trace.model_copy(
        update={
            "started_at": started.started_at,
            "completed_at": finished.completed_at,
            "provider": provider,
            "provider_version": version,
            "outcome": outcome,
            "duration_ms": duration_ms,
            "retry_count": _provider_attempts(observation),
            "timeout": (
                observation.error_code is ActionErrorCode.TIMEOUT
                or observation.payload.get("timed_out") is True
            ),
            "policy_decision": policy,
            "side_effect_possible": bool(
                observation.side_effect_possible
            ),
            "cleanup_required": bool(observation.cleanup_required),
            "cleanup_verified": _cleanup_verified(observation),
            "observation_id": observation.observation_id,
            "evidence_ids": tuple(
                item.evidence_id for item in observation.evidence_refs
            ),
            "artifact_ids": tuple(
                item.artifact_id for item in observation.artifact_refs
            ),
            "error_code": observation.error_code,
            "error_summary": _bounded_summary(observation.summary),
        }
    )
    return {
        "action_id": action_id,
        "call_id": call_id,
        "capability_id": action.tool_id,
        "observation_id": observation.observation_id,
        "invocation": finished.model_dump(mode="json"),
        "summary": observation.summary,
        "trace_json": updated.model_dump_json(),
    }


def tool_cache_rejection_payload(
    task: TaskSpec,
    run_id: str,
    step: int,
    action: AgentAction,
    action_id: str,
    capabilities: Sequence[CapabilityDescriptor],
    budget_configured: bool,
    summary: str,
) -> dict[str, Any]:
    trace = _base_trace(
        task=task,
        run_id=run_id,
        step=step,
        action=action,
        action_id=action_id,
        call_id=f"cache-{action_id}",
        capabilities=capabilities,
        budget_configured=budget_configured,
        reused_cache=True,
    ).model_copy(
        update={
            "outcome": "ok",
            "policy_decision": "cache_suppressed",
        }
    )
    return {
        "action_id": action_id,
        "kind": action.kind.value,
        "summary": summary,
        "trace_json": trace.model_dump_json(),
    }


__all__ = [
    "tool_cache_rejection_payload",
    "tool_finished_payload",
    "tool_started_payload",
]
