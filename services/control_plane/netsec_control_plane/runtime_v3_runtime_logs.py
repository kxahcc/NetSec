"""Deterministic structured-log projection over canonical Run events."""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from typing import Any

from netsec_runtime_v3_contracts import (
    RunEvent,
    RunEventType,
    RuntimeLogSeverity,
    StructuredRuntimeLog,
    TaskSpec,
)

from agent.verification.evidence_redaction import redact_evidence_text


def _text(value: Any, limit: int = 1000) -> str:
    return redact_evidence_text(
        str(value or ""),
        limit,
        preserve_flags=False,
    )


def _trace_payload(event: RunEvent) -> Mapping[str, Any]:
    raw = event.payload.get("trace_json")
    if not isinstance(raw, str):
        return {}
    try:
        value = json.loads(raw)
    except (TypeError, ValueError):
        return {}
    return value if isinstance(value, Mapping) else {}


def _observation_payload(event: RunEvent) -> Mapping[str, Any]:
    raw = event.payload.get("observation")
    return raw if isinstance(raw, Mapping) else {}


def _feedback_payload(event: RunEvent) -> Mapping[str, Any]:
    raw = event.payload.get("feedback")
    return raw if isinstance(raw, Mapping) else {}


def _severity(event: RunEvent) -> RuntimeLogSeverity:
    event_type = event.event_type
    if event_type in {
        RunEventType.TOOL_FAILED,
        RunEventType.WORKSPACE_SYNC_FAILED,
    }:
        return RuntimeLogSeverity.ERROR
    if event_type is RunEventType.RUN_FINISHED:
        status = str(event.payload.get("status") or "")
        return (
            RuntimeLogSeverity.ERROR
            if status == "failed"
            else RuntimeLogSeverity.WARNING
            if status == "partial"
            else RuntimeLogSeverity.INFO
        )
    if event_type in {
        RunEventType.ACTION_REJECTED,
        RunEventType.AGENT_INSTANCE_PAUSED,
        RunEventType.AGENT_INSTANCE_CANCELLED,
    }:
        trace = _trace_payload(event)
        return (
            RuntimeLogSeverity.INFO
            if trace.get("reused_cache") is True
            else RuntimeLogSeverity.WARNING
        )
    if event_type in {
        RunEventType.TOOL_COMPLETED,
        RunEventType.OBSERVATION_RECORDED,
        RunEventType.EVALUATOR_FEEDBACK,
    }:
        trace_outcome = str(_trace_payload(event).get("outcome") or "")
        if trace_outcome in {"error", "crashed"}:
            return RuntimeLogSeverity.ERROR
        if trace_outcome in {"blocked", "pending", "unknown"}:
            return RuntimeLogSeverity.WARNING
        observation = _observation_payload(event)
        observation_status = str(observation.get("status") or "")
        if observation.get("error_code") or observation_status == "error":
            return RuntimeLogSeverity.ERROR
        if observation_status == "blocked":
            return RuntimeLogSeverity.WARNING
        feedback = _feedback_payload(event)
        feedback_status = str(feedback.get("status") or "")
        if feedback_status == "unreachable":
            return RuntimeLogSeverity.ERROR
        if feedback_status in {"rejected", "pending", "unknown"}:
            return RuntimeLogSeverity.WARNING
    return RuntimeLogSeverity.INFO


def _category(event_type: RunEventType) -> str:
    value = event_type.value
    prefix = value.split(".", 1)[0]
    return {
        "tool": "tool",
        "model": "provider",
        "observation": "provider",
        "evaluator": "evaluator",
        "official_result": "evaluator",
        "claim": "verification",
        "verdict": "verification",
        "evidence": "verification",
        "target": "target",
        "workspace": "workspace",
        "context": "context",
        "task": "task_solving",
        "agent_instance": "lifecycle",
        "run": "lifecycle",
    }.get(prefix, "runtime")


def _error_code(event: RunEvent) -> str:
    trace = _trace_payload(event)
    if trace.get("error_code"):
        return _text(trace.get("error_code"), 120)
    observation = _observation_payload(event)
    if observation.get("error_code"):
        return _text(observation.get("error_code"), 120)
    return _text(event.payload.get("error_code"), 120)


def _summary(event: RunEvent) -> str:
    trace = _trace_payload(event)
    observation = _observation_payload(event)
    feedback = _feedback_payload(event)
    for value in (
        event.payload.get("summary"),
        trace.get("error_summary"),
        observation.get("summary"),
        feedback.get("message"),
        event.payload.get("reason"),
        event.payload.get("status"),
    ):
        if str(value or "").strip():
            return _text(value)
    return ""


def _arguments(event: RunEvent) -> dict[str, Any]:
    trace = _trace_payload(event)
    observation = _observation_payload(event)
    feedback = _feedback_payload(event)
    result: dict[str, Any] = {}
    for key, value in (
        ("status", event.payload.get("status")),
        ("reason", event.payload.get("reason")),
        ("summary", _summary(event)),
        ("kind", event.payload.get("kind")),
        ("capability_id", event.payload.get("capability_id")),
        ("outcome", trace.get("outcome")),
        ("observation_status", observation.get("status")),
        ("evaluator_status", feedback.get("status")),
    ):
        if value is None or value == "":
            continue
        result[key] = (
            _text(value)
            if isinstance(value, str)
            else value
        )
    return result


def _step(
    event: RunEvent,
    trace: Mapping[str, Any],
    observation: Mapping[str, Any],
) -> int | None:
    for value in (
        trace.get("step"),
        observation.get("step"),
        event.payload.get("step"),
    ):
        if (
            isinstance(value, int)
            and not isinstance(value, bool)
            and value >= 0
        ):
            return value
    return None


def project_runtime_logs(
    events: Sequence[RunEvent],
    task: TaskSpec,
) -> tuple[StructuredRuntimeLog, ...]:
    project_id = str(task.metadata.get("project_id") or "")
    work_session_id = str(task.metadata.get("work_session_id") or "")
    default_agent = str(task.agent_instance_id or f"{task.task_id}-root")
    logs: list[StructuredRuntimeLog] = []
    for event in events:
        trace = _trace_payload(event)
        observation = _observation_payload(event)
        trace_evidence = trace.get("evidence_ids")
        evidence_id = event.evidence_id
        if not evidence_id and isinstance(trace_evidence, list):
            evidence_id = ",".join(
                str(item)
                for item in trace_evidence
                if str(item or "").strip()
            )
        agent_instance_id = str(
            trace.get("agent_instance_id")
            or event.payload.get("agent_instance_id")
            or observation.get("agent_instance_id")
            or default_agent
        )
        lease_id = _text(
            trace.get("lease_id") or event.payload.get("lease_id"),
            240,
        )
        raw_generation = (
            trace.get("target_generation")
            or event.payload.get("target_generation")
        )
        target_generation = (
            int(raw_generation)
            if isinstance(raw_generation, int)
            and not isinstance(raw_generation, bool)
            and raw_generation > 0
            else None
        )
        logs.append(
            StructuredRuntimeLog(
                log_id=f"log:{event.run_id}:{event.sequence}",
                trace_id=f"run:{event.run_id}",
                run_id=event.run_id,
                project_id=project_id,
                work_session_id=work_session_id,
                agent_instance_id=agent_instance_id,
                sequence=event.sequence,
                step=_step(event, trace, observation),
                occurred_at=event.occurred_at,
                actor=_text(event.actor, 120),
                event_type=event.event_type.value,
                severity=_severity(event),
                category=_category(event.event_type),
                error_code=_error_code(event),
                message_template=(
                    "runtime.event."
                    + event.event_type.value.replace(".", "_")
                ),
                summary=_summary(event),
                action_id=_text(
                    event.action_id
                    or trace.get("action_id")
                    or event.payload.get("action_id"),
                    240,
                ),
                tool_call_id=_text(
                    trace.get("tool_call_id")
                    or event.payload.get("call_id"),
                    240,
                ),
                observation_id=_text(
                    event.observation_id
                    or event.payload.get("observation_id")
                    or trace.get("observation_id")
                    or observation.get("observation_id"),
                    240,
                ),
                evidence_id=_text(evidence_id, 240),
                lease_id=lease_id,
                target_generation=target_generation,
                arguments=_arguments(event),
            )
        )
    return tuple(logs)


__all__ = ["project_runtime_logs"]
