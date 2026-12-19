from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Literal

from netsec_runtime_v3_contracts import (
    MemoryLayer,
    MemoryRecord,
    MemoryTrustStatus,
    Observation,
    TaskSpec,
)

from agent.tools.capability_pack_support import safe_url
from agent.verification.evidence_redaction import redact_evidence_text
from agent.runtime.task_context_projection import task_outcome_projection


DEFAULT_WORKING_TTL_SECONDS = 86_400
DEFAULT_WORK_SESSION_TTL_SECONDS = 2_592_000
DEFAULT_PROJECT_TTL_SECONDS = 15_552_000
MAX_MEMORY_TEXT = 800
MAX_MEMORY_TARGET = 400
MAX_PROVENANCE_REFS = 32
MAX_SELECT_ROWS = 2_048

_TOKEN_SHAPES = (
    re.compile(r"(?<![A-Za-z0-9])(?:sk|pk|rk)-[A-Za-z0-9_-]{8,}"),
    re.compile(r"(?<![A-Za-z0-9])(?:ghp|gho|ghu|ghs|github_pat)_[A-Za-z0-9_]{12,}"),
    re.compile(r"(?<![A-Za-z0-9])AKIA[0-9A-Z]{16}"),
    re.compile(
        r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----.*?"
        r"-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
        re.DOTALL,
    ),
    re.compile(r"(?i)\b(?:flag|ctf|picoctf|htb)\{[^}\r\n]{1,256}\}"),
    re.compile(
        r"(?i)\b(?:flag|solution|answer)\s*[:=]\s*[^\s,;]{4,}",
    ),
)

_SUBMISSION_KINDS = frozenset({"evaluator", "submission", "submission_feedback"})
_SUBMISSION_KEYS = frozenset(
    {
        "answer",
        "flag",
        "raw_body_base64",
        "raw_submission",
        "raw_solution",
        "solution",
        "submission",
        "submission_body",
    }
)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _as_datetime(value: datetime | None) -> datetime:
    if value is None:
        return _utc_now()
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _status_value(value: Any) -> str:
    return str(getattr(value, "value", value) or "").strip().casefold()


def _clamp_confidence(value: Any, *, default: float = 0.5) -> float:
    if isinstance(value, bool):
        return default
    try:
        parsed = float(value)
    except (TypeError, ValueError, OverflowError):
        return default
    return max(0.0, min(1.0, parsed))


def _sanitize_text(value: Any, limit: int) -> str:
    raw = str(value or "")[: max(2048, limit * 4)]
    cleaned = redact_evidence_text(raw, max(2048, limit * 4))
    for pattern in _TOKEN_SHAPES:
        cleaned = pattern.sub("[REDACTED]", cleaned)
    return redact_evidence_text(cleaned, limit).strip()


def _target_key(value: Any) -> str:
    safe = safe_url(str(value or "").strip())
    return _sanitize_text(safe, MAX_MEMORY_TARGET)


def _clean_id(value: Any, limit: int = 240) -> str:
    return str(value or "").strip()[:limit]


def _canonical(value: Any) -> str:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )


def _memory_id(layer: MemoryLayer, scope_key: str, *parts: Any) -> str:
    digest = hashlib.sha256(
        _canonical([layer.value, scope_key, *parts]).encode("utf-8")
    ).hexdigest()
    return f"mem-{digest[:32]}"


def _scope_key(kind: str, *parts: Any) -> str:
    digest = hashlib.sha256(
        _canonical([kind, *parts]).encode("utf-8")
    ).hexdigest()
    return f"{kind}:{digest[:32]}"


@dataclass(frozen=True)
class MemoryScopeContext:
    project_id: str
    work_session_id: str
    run_id: str
    agent_instance_id: str
    task_id: str
    target_key: str
    session_explicit: bool
    instance_key: str
    session_key: str
    project_key: str


def memory_scope_context(task: TaskSpec, run_id: str) -> MemoryScopeContext:
    metadata = task.metadata
    project_id = _clean_id(
        metadata.get("project_id") or metadata.get("engagement_id")
    )
    explicit_session = _clean_id(
        metadata.get("work_session_id")
        or metadata.get("control_plane_conversation_id")
        or metadata.get("conversation_id")
        or metadata.get("sustained_operation_id")
        or metadata.get("operation_id")
    )
    work_session_id = explicit_session or f"run:{_clean_id(run_id)}"
    agent_instance_id = _clean_id(
        task.agent_instance_id or metadata.get("agent_instance_id")
    ) or f"{_clean_id(run_id)}-root"
    return MemoryScopeContext(
        project_id=project_id,
        work_session_id=work_session_id,
        run_id=_clean_id(run_id),
        agent_instance_id=agent_instance_id,
        task_id=_clean_id(task.task_id),
        target_key=_target_key(task.target),
        session_explicit=bool(explicit_session),
        instance_key=_scope_key(
            "instance",
            project_id or "unbound",
            work_session_id,
            _clean_id(run_id),
            agent_instance_id,
        ),
        session_key=_scope_key(
            "session",
            project_id or "unbound",
            work_session_id,
        ),
        project_key=_scope_key("project", project_id) if project_id else "",
    )


@dataclass(frozen=True)
class _MemoryPolicyView:
    mode: Literal["disabled", "read", "read_write"]
    max_records: int | None
    working_ttl_seconds: int
    work_session_ttl_seconds: int
    project_ttl_seconds: int


def _memory_policy(task: TaskSpec) -> _MemoryPolicyView:
    profile = task.agent_profile
    if profile is None:
        return _MemoryPolicyView(
            mode="read_write",
            max_records=None,
            working_ttl_seconds=DEFAULT_WORKING_TTL_SECONDS,
            work_session_ttl_seconds=DEFAULT_WORK_SESSION_TTL_SECONDS,
            project_ttl_seconds=DEFAULT_PROJECT_TTL_SECONDS,
        )
    policy = profile.memory_policy
    return _MemoryPolicyView(
        mode=policy.mode,
        max_records=policy.max_records,
        working_ttl_seconds=policy.working_ttl_seconds,
        work_session_ttl_seconds=policy.work_session_ttl_seconds,
        project_ttl_seconds=policy.project_ttl_seconds,
    )


def _can_recall(policy: _MemoryPolicyView) -> bool:
    return policy.mode != "disabled" and (
        policy.max_records is None or policy.max_records > 0
    )


def _can_write(policy: _MemoryPolicyView) -> bool:
    return policy.mode == "read_write" and (
        policy.max_records is None or policy.max_records > 0
    )


def memory_cross_run_allowed(task: TaskSpec) -> bool:
    """Competition/evaluated tasks disable cross-run memory unless opted in."""

    if task.metadata.get("cross_run_memory") is True:
        return True
    if task_outcome_projection(task)["requires_official_submission"]:
        return False
    if task.metadata.get("competition") is True:
        return False
    profile = task.agent_profile
    profile_context = (
        _status_value(profile.target_context) if profile is not None else ""
    )
    task_context = _status_value(task.metadata.get("target_context"))
    return "competition" not in {profile_context, task_context}


def _resident_layer_key(scope: MemoryScopeContext, layer: MemoryLayer) -> str:
    return {
        MemoryLayer.AGENT_INSTANCE: scope.instance_key,
        MemoryLayer.WORK_SESSION: scope.session_key,
        MemoryLayer.PROJECT: scope.project_key,
        MemoryLayer.GLOBAL_KNOWLEDGE: "global",
    }[layer]


def _evidence_and_artifacts(
    observation: Observation,
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    evidence_ids = tuple(
        dict.fromkeys(
            str(ref.evidence_id)
            for ref in observation.evidence_refs
            if str(ref.evidence_id).strip()
        )
    )[:MAX_PROVENANCE_REFS]
    artifacts: list[str] = []
    for ref in observation.evidence_refs:
        if ref.artifact is not None and ref.artifact.artifact_id:
            artifacts.append(ref.artifact.artifact_id)
    artifacts.extend(ref.artifact_id for ref in observation.artifact_refs if ref.artifact_id)
    return evidence_ids, tuple(dict.fromkeys(artifacts))[:MAX_PROVENANCE_REFS]


def _observation_source(observation: Observation) -> tuple[str, str]:
    trust = str(observation.trust_level or "").casefold()
    source = str(observation.source_capability or "").casefold()
    kind = str(observation.kind or "").casefold()
    if trust == "operator":
        category = "operator"
    elif trust == "platform":
        if kind == "verdict" or source == "judge" or "judge" in source:
            category = "judge_verdict"
        elif source == "verifier" or "verifier" in source:
            category = "verifier_verdict"
        elif "evaluator" in source:
            category = "evaluator"
        else:
            category = "platform"
    elif trust == "model":
        category = "model_observation"
    elif trust == "capability":
        category = "capability_observation"
    else:
        category = "target_observation"
    source_ref = _sanitize_text(observation.source_capability or kind, 240)
    return category, source_ref


def _contains_raw_submission(observation: Observation) -> bool:
    kind = str(observation.kind or "").casefold()
    source = str(observation.source_capability or "").casefold()
    if kind in _SUBMISSION_KINDS or "evaluator" in source:
        return True
    return any(str(key).casefold() in _SUBMISSION_KEYS for key in observation.payload)


def _memory_candidate(observation: Observation) -> bool:
    if _contains_raw_submission(observation):
        return False
    return bool(
        observation.evidence_refs
        or observation.artifact_refs
        or observation.payload.get("remember") is True
    )


def _build_record(
    *,
    task: TaskSpec,
    scope: MemoryScopeContext,
    layer: MemoryLayer,
    memory_id: str,
    kind: str,
    target: str,
    summary: str,
    trust_status: MemoryTrustStatus,
    confidence: float,
    source_kind: str,
    source_ref: str,
    source_run_id: str = "",
    source_observation_id: str = "",
    source_agent_instance_id: str = "",
    source_evidence_ids: Sequence[str] = (),
    artifact_refs: Sequence[str] = (),
    created_at: datetime,
    expires_at: datetime | None,
    promoted_at: datetime | None = None,
    promoted_by: str = "",
    promotion_reason: str = "",
) -> MemoryRecord | None:
    safe_summary = _sanitize_text(summary, MAX_MEMORY_TEXT)
    if not safe_summary:
        return None
    scope_key = _resident_layer_key(scope, layer)
    if not scope_key:
        return None
    if layer in {MemoryLayer.AGENT_INSTANCE, MemoryLayer.WORK_SESSION} and not scope.work_session_id:
        return None
    if layer is MemoryLayer.PROJECT and not scope.project_id:
        return None
    return MemoryRecord(
        memory_id=memory_id,
        layer=layer,
        scope_key=scope_key,
        project_id=scope.project_id,
        work_session_id=(
            scope.work_session_id
            if layer in {MemoryLayer.AGENT_INSTANCE, MemoryLayer.WORK_SESSION}
            else ""
        ),
        run_id=scope.run_id if layer is MemoryLayer.AGENT_INSTANCE else "",
        agent_instance_id=(
            scope.agent_instance_id if layer is MemoryLayer.AGENT_INSTANCE else ""
        ),
        task_id=scope.task_id if layer is not MemoryLayer.GLOBAL_KNOWLEDGE else "",
        kind=_sanitize_text(kind or "observation", 80) or "observation",
        target=_target_key(target),
        summary=safe_summary,
        trust_status=trust_status,
        confidence=_clamp_confidence(confidence),
        source_kind=_sanitize_text(source_kind or "observation", 80) or "observation",
        source_ref=_sanitize_text(source_ref, 240),
        source_run_id=_clean_id(source_run_id),
        source_observation_id=_clean_id(source_observation_id),
        source_agent_instance_id=_clean_id(source_agent_instance_id),
        source_evidence_ids=tuple(
            _clean_id(item) for item in dict.fromkeys(source_evidence_ids) if _clean_id(item)
        )[:MAX_PROVENANCE_REFS],
        artifact_refs=tuple(
            _clean_id(item) for item in dict.fromkeys(artifact_refs) if _clean_id(item)
        )[:MAX_PROVENANCE_REFS],
        created_at=created_at,
        updated_at=created_at,
        expires_at=expires_at,
        promoted_at=promoted_at,
        promoted_by=_sanitize_text(promoted_by, 80),
        promotion_reason=_sanitize_text(promotion_reason, 400),
    )


def _observation_record(
    *,
    task: TaskSpec,
    scope: MemoryScopeContext,
    run_id: str,
    observation: Observation,
    now: datetime,
    ttl_seconds: int,
) -> MemoryRecord | None:
    if not _memory_candidate(observation):
        return None
    evidence_ids, artifact_refs = _evidence_and_artifacts(observation)
    source_kind, source_ref = _observation_source(observation)
    memory_id = _memory_id(
        MemoryLayer.AGENT_INSTANCE,
        scope.instance_key,
        observation.observation_id,
        run_id,
        task.task_id,
    )
    return _build_record(
        task=task,
        scope=scope,
        layer=MemoryLayer.AGENT_INSTANCE,
        memory_id=memory_id,
        kind=observation.kind or "observation",
        target=observation.target or task.target,
        summary=observation.summary,
        trust_status=MemoryTrustStatus.CANDIDATE,
        confidence=0.5,
        source_kind=source_kind,
        source_ref=source_ref,
        source_run_id=run_id,
        source_observation_id=observation.observation_id,
        source_agent_instance_id=scope.agent_instance_id,
        source_evidence_ids=evidence_ids,
        artifact_refs=artifact_refs,
        created_at=now,
        expires_at=now + timedelta(seconds=max(60, int(ttl_seconds))),
    )


def _task_goal_record(
    *,
    task: TaskSpec,
    scope: MemoryScopeContext,
    run_id: str,
    now: datetime,
    ttl_seconds: int,
) -> MemoryRecord | None:
    if not scope.project_id or not scope.session_explicit:
        return None
    return _build_record(
        task=task,
        scope=scope,
        layer=MemoryLayer.WORK_SESSION,
        memory_id=_memory_id(
            MemoryLayer.WORK_SESSION,
            scope.session_key,
            "task_goal",
            task.task_id,
            run_id,
        ),
        kind="task_goal",
        target=task.target,
        summary=task.objective,
        trust_status=MemoryTrustStatus.CONFIRMED,
        confidence=1.0,
        source_kind="platform",
        source_ref="task_contract",
        source_run_id=run_id,
        source_agent_instance_id=scope.agent_instance_id,
        created_at=now,
        expires_at=now + timedelta(seconds=max(60, int(ttl_seconds))),
        promoted_at=now,
        promoted_by="platform",
        promotion_reason="successful_task_goal",
    )


def _is_authoritative_verdict(observation: Observation) -> bool:
    if (
        str(observation.kind or "").casefold() != "verdict"
        or observation.status != "ok"
        or str(observation.trust_level or "").casefold() != "platform"
        or not observation.evidence_refs
    ):
        return False
    source = str(observation.source_capability or "").casefold()
    if source not in {"judge", "verifier"} and "judge" not in source and "verifier" not in source:
        return False
    return str(observation.payload.get("verdict_status") or "").casefold() == "accepted"


def _confirmed_session_observation(
    *,
    task: TaskSpec,
    scope: MemoryScopeContext,
    run_id: str,
    observation: Observation,
    now: datetime,
    ttl_seconds: int,
) -> MemoryRecord | None:
    evidence_ids, artifact_refs = _evidence_and_artifacts(observation)
    source_kind, source_ref = _observation_source(observation)
    return _build_record(
        task=task,
        scope=scope,
        layer=MemoryLayer.WORK_SESSION,
        memory_id=_memory_id(
            MemoryLayer.WORK_SESSION,
            scope.session_key,
            observation.kind,
            observation.observation_id,
            run_id,
        ),
        kind=observation.kind or "decision",
        target=observation.target or task.target,
        summary=observation.summary,
        trust_status=MemoryTrustStatus.CONFIRMED,
        confidence=1.0,
        source_kind=source_kind,
        source_ref=source_ref,
        source_run_id=run_id,
        source_observation_id=observation.observation_id,
        source_agent_instance_id=scope.agent_instance_id,
        source_evidence_ids=evidence_ids,
        artifact_refs=artifact_refs,
        created_at=now,
        expires_at=now + timedelta(seconds=max(60, int(ttl_seconds))),
        promoted_at=now,
        promoted_by="platform" if source_kind == "platform" else "operator",
        promotion_reason="successful_run_decision",
    )


def _accepted_project_fact(
    *,
    task: TaskSpec,
    scope: MemoryScopeContext,
    run_id: str,
    observation: Observation,
    now: datetime,
    ttl_seconds: int,
) -> MemoryRecord | None:
    if not _is_authoritative_verdict(observation) or not scope.project_key:
        return None
    evidence_ids, artifact_refs = _evidence_and_artifacts(observation)
    source = str(observation.source_capability or "").casefold()
    confirmed_by = "judge" if "judge" in source else "verifier"
    source_kind, source_ref = _observation_source(observation)
    fact_key = str(
        observation.payload.get("canonical_finding_id")
        or observation.payload.get("verdict_id")
        or observation.payload.get("claim_id")
        or observation.observation_id
    )
    return _build_record(
        task=task,
        scope=scope,
        layer=MemoryLayer.PROJECT,
        memory_id=_memory_id(
            MemoryLayer.PROJECT,
            scope.project_key,
            fact_key,
            evidence_ids,
        ),
        kind="accepted_fact",
        target=observation.target or task.target,
        summary=observation.summary,
        trust_status=MemoryTrustStatus.CONFIRMED,
        confidence=1.0,
        source_kind=source_kind,
        source_ref=source_ref,
        source_run_id=run_id,
        source_observation_id=observation.observation_id,
        source_agent_instance_id=scope.agent_instance_id,
        source_evidence_ids=evidence_ids,
        artifact_refs=artifact_refs,
        created_at=now,
        expires_at=now + timedelta(seconds=max(60, int(ttl_seconds))),
        promoted_at=now,
        promoted_by=confirmed_by,
        promotion_reason="accepted_verdict",
    )


def _rank_records(
    records: Sequence[MemoryRecord],
    *,
    target_key: str,
    limit: int,
) -> tuple[MemoryRecord, ...]:
    if limit <= 0:
        return ()
    layer_rank = {
        MemoryLayer.PROJECT: 0,
        MemoryLayer.WORK_SESSION: 1,
        MemoryLayer.GLOBAL_KNOWLEDGE: 2,
        MemoryLayer.AGENT_INSTANCE: 3,
    }
    trust_rank = {
        MemoryTrustStatus.CONFIRMED: 0,
        MemoryTrustStatus.CANDIDATE: 1,
    }

    def sort_key(record: MemoryRecord) -> tuple[Any, ...]:
        exact_target = 0 if target_key and record.target == target_key else 1
        return (
            trust_rank[record.trust_status],
            layer_rank[record.layer],
            exact_target,
            -_as_datetime(record.created_at).timestamp(),
            record.memory_id,
        )

    ranked = sorted(records, key=sort_key)
    selected: list[MemoryRecord] = []
    seen: set[tuple[str, str, str, str]] = set()
    for record in ranked:
        signature = (
            record.layer.value,
            record.target,
            record.kind,
            record.summary,
        )
        if signature in seen:
            continue
        seen.add(signature)
        selected.append(record)
        if len(selected) >= limit:
            break
    return tuple(selected)

