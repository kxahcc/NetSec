"""Project capability-result projection over authoritative Runtime V3 events."""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime
from typing import Any

from netsec_runtime_v3_contracts import Observation, RunEventType, TaskSpec

from .runtime_v3_capability_results import normalize_observation


_INTERNAL_OBSERVATION_KINDS = frozenset(
    {
        "approval",
        "action_policy",
        "action_rejected",
        "cleanup_required",
        "context_compacted",
        "delegation_error",
        "delegation_policy_blocked",
        "delegation_result",
        "evaluator_required",
        "mutation_cleanup",
        "pending_action_recovery",
        "policy_blocked",
        "recovery",
        "recovery_required",
        "reflection",
        "verifier",
    }
)


def _evidence_by_observation(
    events: tuple[Any, ...],
) -> dict[str, tuple[str, ...]]:
    mapping: dict[str, list[str]] = {}
    for event in events:
        if event.event_type is not RunEventType.EVIDENCE_BOUND:
            continue
        raw = event.payload.get("evidence")
        if not isinstance(raw, Mapping):
            continue
        observation_id = str(
            raw.get("observation_id") or event.observation_id or ""
        )
        evidence_id = str(
            raw.get("evidence_id") or event.evidence_id or ""
        )
        if observation_id and evidence_id:
            values = mapping.setdefault(observation_id, [])
            if evidence_id not in values:
                values.append(evidence_id)
    return {key: tuple(values) for key, values in mapping.items()}


def _tool_provenance_by_observation(
    events: tuple[Any, ...],
) -> dict[str, tuple[str, int | None]]:
    starts: dict[str, datetime] = {}
    mapping: dict[str, tuple[str, int | None]] = {}
    for event in events:
        if event.event_type is RunEventType.TOOL_STARTED:
            action_id = str(
                event.action_id or event.payload.get("action_id") or ""
            )
            if action_id:
                starts[action_id] = event.occurred_at
            continue
        if event.event_type not in {
            RunEventType.TOOL_COMPLETED,
            RunEventType.TOOL_FAILED,
        }:
            continue
        observation_id = str(
            event.observation_id or event.payload.get("observation_id") or ""
        )
        action_id = str(
            event.action_id or event.payload.get("action_id") or ""
        )
        if not observation_id:
            continue
        duration_ms: int | None = None
        started_at = starts.get(action_id)
        if started_at is not None:
            duration_ms = max(
                0,
                int(
                    (event.occurred_at - started_at).total_seconds() * 1000
                ),
            )
        mapping[observation_id] = (action_id, duration_ms)
    return mapping


def _task_environment_provenance(task: TaskSpec) -> tuple[str, str]:
    raw = task.metadata.get("environment")
    environment_id = str(task.environment_id or "")
    environment_kind = ""
    if isinstance(raw, Mapping):
        environment_id = str(
            raw.get("environment_id") or environment_id or ""
        )
        environment_kind = str(raw.get("kind") or "")
    return environment_id, environment_kind


def run_capability_results(
    *,
    project_id: str,
    run_id: str,
    task: TaskSpec,
    events: tuple[Any, ...],
) -> tuple[Any, ...]:
    del run_id
    work_session_id = str(task.metadata.get("work_session_id") or "")
    evidence_map = _evidence_by_observation(events)
    tool_provenance = _tool_provenance_by_observation(events)
    environment_id, environment_kind = _task_environment_provenance(task)
    results: list[Any] = []
    for event in events:
        if event.event_type is not RunEventType.OBSERVATION_RECORDED:
            continue
        raw = event.payload.get("observation")
        if not isinstance(raw, Mapping):
            continue
        try:
            observation = Observation.model_validate(raw)
        except ValueError:
            continue
        if observation.kind in _INTERNAL_OBSERVATION_KINDS:
            continue
        if (
            observation.trust_level != "capability"
            and observation.kind not in {"evaluator", "flag_candidates"}
        ):
            continue
        action_id, duration_ms = tool_provenance.get(
            observation.observation_id,
            ("", None),
        )
        action_id = str(event.action_id or action_id)
        results.append(
            normalize_observation(
                observation,
                project_id=project_id,
                work_session_id=work_session_id,
                evidence_ids=evidence_map.get(
                    observation.observation_id,
                    (),
                ),
                action_id=action_id,
                duration_ms=duration_ms,
                environment_id=environment_id,
                environment_kind=environment_kind,
            )
        )
    return tuple(results)
