from __future__ import annotations

import threading
from collections.abc import Mapping, Sequence
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from netsec_runtime_v3_contracts import (
    MemoryAuditAction,
    MemoryLayer,
    MemoryRecord,
    MemoryTrustStatus,
    Observation,
    RunStatus,
    TaskSpec,
)

from agent.harness.memory_policy import (
    MAX_MEMORY_TEXT,
    MAX_PROVENANCE_REFS,
    _accepted_project_fact,
    _as_datetime,
    _build_record,
    _can_recall,
    _can_write,
    _clamp_confidence,
    _clean_id,
    _confirmed_session_observation,
    _contains_raw_submission,
    _memory_candidate,
    _memory_id,
    _memory_policy,
    _observation_record,
    _rank_records,
    _resident_layer_key,
    _sanitize_text,
    _status_value,
    _task_goal_record,
    memory_cross_run_allowed,
    memory_scope_context,
)
from agent.harness.memory_store import (
    _InMemoryBackend,
    _SQLiteBackend,
    scrubbed_memory_record,
)

_PROJECT_AUTHORITIES = frozenset({"judge", "verifier", "platform"})
_SESSION_AUTHORITIES = frozenset({"judge", "verifier", "platform", "operator"})
_LAYER_RANK = {
    MemoryLayer.AGENT_INSTANCE: 0,
    MemoryLayer.WORK_SESSION: 1,
    MemoryLayer.PROJECT: 2,
    MemoryLayer.GLOBAL_KNOWLEDGE: 3,
}


def _normalize_authority(value: str) -> str:
    normalized = _status_value(value).replace("-", "_")
    if normalized in {"evidence_judge", "judge_verdict"}:
        return "judge"
    if normalized in {"objective_verifier", "verifier_verdict"}:
        return "verifier"
    return normalized


class RuntimeMemoryPort:
    """Shared four-layer memory policy implemented over a durable backend."""

    def __init__(self, backend: Any) -> None:
        self._backend = backend
        self._lock = threading.RLock()

    def remember(
        self,
        *,
        task: TaskSpec,
        run_id: str,
        observation: Observation,
        now: datetime | None = None,
    ) -> None:
        at = _as_datetime(now)
        policy = _memory_policy(task)
        if not _can_write(policy):
            return
        if not _memory_candidate(observation):
            return
        scope = memory_scope_context(task, run_id)
        record = _observation_record(
            task=task,
            scope=scope,
            run_id=run_id,
            observation=observation,
            now=at,
            ttl_seconds=policy.working_ttl_seconds,
        )
        if record is None:
            return
        with self._lock:
            self._backend.expire_due(at)
            self._backend.insert(
                record,
                action=MemoryAuditAction.WRITTEN,
                actor="runtime",
                reason="observation_candidate",
                occurred_at=at,
            )

    def recall(
        self,
        *,
        task: TaskSpec,
        run_id: str,
        step: int,
        limit: int = 8,
        include_global: bool = False,
        now: datetime | None = None,
    ) -> tuple[Mapping[str, Any], ...]:
        del step
        at = _as_datetime(now)
        policy = _memory_policy(task)
        if not _can_recall(policy):
            return ()
        effective_limit = max(0, int(limit))
        if policy.max_records is not None:
            effective_limit = min(effective_limit, int(policy.max_records))
        if effective_limit <= 0:
            return ()
        scope = memory_scope_context(task, run_id)
        cross_run = memory_cross_run_allowed(task)
        layers = [MemoryLayer.AGENT_INSTANCE]
        scope_keys = [scope.instance_key]
        if cross_run:
            if scope.session_key:
                layers.append(MemoryLayer.WORK_SESSION)
                scope_keys.append(scope.session_key)
            if scope.project_key:
                layers.append(MemoryLayer.PROJECT)
                scope_keys.append(scope.project_key)
            if include_global:
                layers.append(MemoryLayer.GLOBAL_KNOWLEDGE)
                scope_keys.append("global")
        with self._lock:
            self._backend.expire_due(at)
            records = self._backend.select(
                layers=tuple(layers),
                scope_keys=tuple(scope_keys),
                target_key=scope.target_key,
                include_deleted=False,
                now=at,
            )
        ranked = _rank_records(
            records,
            target_key=scope.target_key,
            limit=effective_limit,
        )
        return tuple(record.model_dump(mode="json") for record in ranked)

    def finalize_run(
        self,
        *,
        task: TaskSpec,
        run_id: str,
        status: RunStatus | str,
        reason: Any = "",
        observations: Sequence[Observation] = (),
        now: datetime | None = None,
    ) -> int:
        del reason
        at = _as_datetime(now)
        policy = _memory_policy(task)
        if not _can_write(policy) or not memory_cross_run_allowed(task):
            return 0
        if _status_value(status) != RunStatus.SUCCEEDED.value:
            return 0
        scope = memory_scope_context(task, run_id)
        if not scope.project_id:
            return 0
        pending: list[tuple[MemoryRecord, MemoryAuditAction, str, str]] = []
        goal = _task_goal_record(
            task=task,
            scope=scope,
            run_id=run_id,
            now=at,
            ttl_seconds=policy.work_session_ttl_seconds,
        )
        if goal is not None:
            pending.append((goal, MemoryAuditAction.WRITTEN, "platform", "successful_task_goal"))
        can_write_session = bool(scope.session_explicit and scope.project_id)
        for observation in observations:
            if _contains_raw_submission(observation):
                continue
            trust = str(observation.trust_level or "").casefold()
            kind = str(observation.kind or "").casefold()
            session_decision = (
                observation.status == "ok"
                and (
                    trust == "operator"
                    or (trust == "platform" and kind in {"approval", "verification"})
                )
            )
            if can_write_session and session_decision:
                record = _confirmed_session_observation(
                    task=task,
                    scope=scope,
                    run_id=run_id,
                    observation=observation,
                    now=at,
                    ttl_seconds=policy.work_session_ttl_seconds,
                )
                if record is not None:
                    pending.append(
                        (
                            record,
                            MemoryAuditAction.WRITTEN,
                            record.promoted_by or "platform",
                            "successful_run_decision",
                        )
                    )
            fact = _accepted_project_fact(
                task=task,
                scope=scope,
                run_id=run_id,
                observation=observation,
                now=at,
                ttl_seconds=policy.project_ttl_seconds,
            )
            if fact is not None:
                pending.append(
                    (
                        fact,
                        MemoryAuditAction.PROMOTED,
                        fact.promoted_by or "platform",
                        "accepted_verdict",
                    )
                )
        inserted = 0
        with self._lock:
            self._backend.expire_due(at)
            for record, action, actor, audit_reason in pending:
                if self._backend.insert(
                    record,
                    action=action,
                    actor=actor,
                    reason=audit_reason,
                    occurred_at=at,
                ):
                    inserted += 1
        return inserted

    def promote(
        self,
        *,
        task: TaskSpec,
        run_id: str,
        memory_id: str,
        target_layer: MemoryLayer | str,
        confirmed_by: str,
        reason: str,
        evidence_ids: Sequence[str] = (),
        confidence: float | None = None,
        now: datetime | None = None,
    ) -> Mapping[str, Any] | None:
        at = _as_datetime(now)
        policy = _memory_policy(task)
        if not _can_write(policy) or not memory_cross_run_allowed(task):
            return None
        try:
            target = (
                target_layer
                if isinstance(target_layer, MemoryLayer)
                else MemoryLayer(str(target_layer))
            )
        except ValueError as exc:
            raise ValueError(f"invalid target memory layer: {target_layer}") from exc
        if target not in {MemoryLayer.WORK_SESSION, MemoryLayer.PROJECT}:
            raise ValueError("only work_session and project promotion are supported")
        authority = _normalize_authority(confirmed_by)
        allowed = (
            _PROJECT_AUTHORITIES if target is MemoryLayer.PROJECT else _SESSION_AUTHORITIES
        )
        if authority not in allowed:
            raise ValueError(
                f"authority {authority or confirmed_by!r} cannot promote to {target.value}"
            )
        reason_text = _sanitize_text(reason, 400)
        if not reason_text:
            raise ValueError("memory promotion requires an explicit reason")
        scope = memory_scope_context(task, run_id)
        with self._lock:
            self._backend.expire_due(at)
            source = self._backend.get(str(memory_id))
        if source is None or source.deleted_at is not None:
            return None
        if source.layer is MemoryLayer.GLOBAL_KNOWLEDGE:
            return None
        if _LAYER_RANK[target] <= _LAYER_RANK[source.layer]:
            return None
        if not scope.project_id or source.project_id != scope.project_id:
            return None
        evidence = tuple(
            dict.fromkeys(
                _clean_id(item)
                for item in (*source.source_evidence_ids, *evidence_ids)
                if _clean_id(item)
            )
        )[:MAX_PROVENANCE_REFS]
        if target is MemoryLayer.PROJECT:
            if not scope.project_key or not evidence:
                raise ValueError("project promotion requires evidence ids")
            ttl_seconds = policy.project_ttl_seconds
            target_scope_key = scope.project_key
        else:
            if not scope.session_explicit or not scope.session_key:
                return None
            if source.work_session_id and source.work_session_id != scope.work_session_id:
                return None
            ttl_seconds = policy.work_session_ttl_seconds
            target_scope_key = scope.session_key
        record = _build_record(
            task=task,
            scope=scope,
            layer=target,
            memory_id=_memory_id(
                target,
                target_scope_key,
                "promote",
                source.memory_id,
                authority,
                reason_text,
                evidence,
            ),
            kind=source.kind,
            target=source.target or task.target,
            summary=source.summary,
            trust_status=MemoryTrustStatus.CONFIRMED,
            confidence=_clamp_confidence(confidence, default=1.0),
            source_kind=source.source_kind,
            source_ref=source.source_ref,
            source_run_id=source.source_run_id,
            source_observation_id=source.source_observation_id,
            source_agent_instance_id=source.source_agent_instance_id,
            source_evidence_ids=evidence,
            artifact_refs=source.artifact_refs,
            created_at=at,
            expires_at=at + timedelta(seconds=max(60, int(ttl_seconds))),
            promoted_at=at,
            promoted_by=authority,
            promotion_reason=reason_text,
        )
        if record is None:
            return None
        with self._lock:
            self._backend.insert(
                record,
                action=MemoryAuditAction.PROMOTED,
                actor=authority,
                reason=reason_text,
                occurred_at=at,
            )
        return record.model_dump(mode="json")

    def remember_global(
        self,
        *,
        kind: str,
        summary: str,
        source_ref: str,
        confidence: float = 1.0,
        expires_at: datetime | None = None,
        now: datetime | None = None,
    ) -> Mapping[str, Any] | None:
        at = _as_datetime(now)
        safe_kind = _sanitize_text(kind or "knowledge", 80) or "knowledge"
        safe_summary = _sanitize_text(summary, MAX_MEMORY_TEXT)
        safe_ref = _sanitize_text(source_ref, 240)
        if not safe_summary or not safe_ref:
            raise ValueError("global knowledge memory requires summary and source_ref")
        record = MemoryRecord(
            memory_id=_memory_id(
                MemoryLayer.GLOBAL_KNOWLEDGE,
                "global",
                safe_kind,
                safe_ref,
                safe_summary,
            ),
            layer=MemoryLayer.GLOBAL_KNOWLEDGE,
            scope_key="global",
            kind=safe_kind,
            target="",
            summary=safe_summary,
            trust_status=MemoryTrustStatus.CONFIRMED,
            confidence=_clamp_confidence(confidence, default=1.0),
            source_kind="global_knowledge",
            source_ref=safe_ref,
            created_at=at,
            updated_at=at,
            expires_at=_as_datetime(expires_at) if expires_at is not None else None,
        )
        with self._lock:
            self._backend.insert(
                record,
                action=MemoryAuditAction.WRITTEN,
                actor="platform",
                reason="global_catalog",
                occurred_at=at,
            )
        return record.model_dump(mode="json")

    def list_records(
        self,
        *,
        task: TaskSpec,
        run_id: str,
        layers: Sequence[MemoryLayer | str] = (),
        include_deleted: bool = False,
        limit: int = 200,
        now: datetime | None = None,
    ) -> tuple[Mapping[str, Any], ...]:
        at = _as_datetime(now)
        scope = memory_scope_context(task, run_id)
        requested = (
            tuple(
                layer if isinstance(layer, MemoryLayer) else MemoryLayer(str(layer))
                for layer in layers
            )
            if layers
            else (
                MemoryLayer.AGENT_INSTANCE,
                MemoryLayer.WORK_SESSION,
                MemoryLayer.PROJECT,
            )
        )
        pairs: list[tuple[MemoryLayer, str]] = []
        for layer in requested:
            key = _resident_layer_key(scope, layer)
            if key:
                pairs.append((layer, key))
        if not pairs:
            return ()
        with self._lock:
            self._backend.expire_due(at)
            records = self._backend.select(
                layers=tuple(layer for layer, _ in pairs),
                scope_keys=tuple(dict.fromkeys(key for _, key in pairs)),
                target_key="",
                include_deleted=include_deleted,
                now=at,
            )
        allowed_pairs = set(pairs)
        records = [record for record in records if (record.layer, record.scope_key) in allowed_pairs]
        records.sort(
            key=lambda record: (
                -_as_datetime(record.created_at).timestamp(),
                record.memory_id,
            )
        )
        return tuple(
            record.model_dump(mode="json")
            for record in records[: max(0, int(limit))]
        )

    def delete(
        self,
        *,
        memory_id: str,
        actor: str = "operator",
        reason: str = "operator_delete",
        now: datetime | None = None,
    ) -> bool:
        at = _as_datetime(now)
        reason_text = _sanitize_text(reason, 160) or "operator_delete"
        with self._lock:
            self._backend.expire_due(at)
            record = self._backend.get(str(memory_id))
            if record is None or record.deleted_at is not None:
                return False
            scrubbed = scrubbed_memory_record(record, now=at, reason=reason_text)
            return self._backend.update(
                scrubbed,
                action=MemoryAuditAction.DELETED,
                actor=_sanitize_text(actor, 80) or "operator",
                reason=reason_text,
                occurred_at=at,
            )

    def list_project_records(
        self,
        *,
        project_id: str,
        work_session_id: str = "",
        layers: Sequence[MemoryLayer | str] = (),
        include_deleted: bool = False,
        limit: int = 200,
        now: datetime | None = None,
    ) -> tuple[Mapping[str, Any], ...]:
        project = _clean_id(project_id)
        if not project:
            return ()
        at = _as_datetime(now)
        normalized_layers = tuple(
            dict.fromkeys(
                layer if isinstance(layer, MemoryLayer) else MemoryLayer(str(layer))
                for layer in layers
                if str(layer)
            )
        )
        with self._lock:
            self._backend.expire_due(at)
            records = self._backend.select_project(
                project_id=project,
                work_session_id=_clean_id(work_session_id),
                layers=normalized_layers,
                include_deleted=include_deleted,
                now=at,
            )
        records.sort(
            key=lambda record: (
                -_as_datetime(record.created_at).timestamp(),
                record.memory_id,
            )
        )
        return tuple(
            record.model_dump(mode="json")
            for record in records[: max(0, int(limit))]
        )

    def delete_project_record(
        self,
        *,
        project_id: str,
        memory_id: str,
        actor: str = "operator",
        reason: str = "operator_delete",
        now: datetime | None = None,
    ) -> bool:
        project = _clean_id(project_id)
        if not project:
            return False
        at = _as_datetime(now)
        reason_text = _sanitize_text(reason, 160) or "operator_delete"
        with self._lock:
            self._backend.expire_due(at)
            record = self._backend.get(str(memory_id))
            if (
                record is None
                or record.deleted_at is not None
                or record.project_id != project
            ):
                return False
            scrubbed = scrubbed_memory_record(record, now=at, reason=reason_text)
            return self._backend.update(
                scrubbed,
                action=MemoryAuditAction.DELETED,
                actor=_sanitize_text(actor, 80) or "operator",
                reason=reason_text,
                occurred_at=at,
            )

    def purge_expired(self, *, now: datetime | None = None) -> int:
        at = _as_datetime(now)
        with self._lock:
            return self._backend.expire_due(at)

    def audit_log(
        self,
        *,
        memory_id: str = "",
        limit: int = 200,
    ) -> tuple[Mapping[str, Any], ...]:
        return self._backend.audit_log(memory_id=memory_id, limit=limit)


class NullMemoryPort:
    def remember(self, **_: Any) -> None:
        return None

    def recall(self, **_: Any) -> tuple[Mapping[str, Any], ...]:
        return ()

    def finalize_run(self, **_: Any) -> int:
        return 0

    def promote(self, **_: Any) -> Mapping[str, Any] | None:
        return None

    def remember_global(self, **_: Any) -> Mapping[str, Any] | None:
        return None

    def list_records(self, **_: Any) -> tuple[Mapping[str, Any], ...]:
        return ()

    def list_project_records(self, **_: Any) -> tuple[Mapping[str, Any], ...]:
        return ()

    def delete(self, **_: Any) -> bool:
        return False

    def delete_project_record(self, **_: Any) -> bool:
        return False

    def purge_expired(self, **_: Any) -> int:
        return 0

    def audit_log(self, **_: Any) -> tuple[Mapping[str, Any], ...]:
        return ()


class InMemoryMemoryPort(RuntimeMemoryPort):
    def __init__(self) -> None:
        super().__init__(_InMemoryBackend())


class SQLiteMemoryPort(RuntimeMemoryPort):
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        super().__init__(_SQLiteBackend(self.path))


def recall_context_memory(
    memory: Any,
    *,
    task: TaskSpec,
    run_id: str,
    step: int,
    limit: int,
) -> tuple[Mapping[str, Any], ...]:
    if isinstance(memory, NullMemoryPort) or not _can_recall(_memory_policy(task)):
        return ()
    try:
        return tuple(
            memory.recall(
                task=task,
                run_id=run_id,
                step=step,
                limit=limit,
            )
        )
    except Exception:  # noqa: BLE001 - memory cannot break the execution loop
        return ()


def remember_observation_memory(
    memory: Any,
    *,
    task: TaskSpec | None,
    run_id: str,
    observation: Observation,
) -> None:
    if task is None or isinstance(memory, NullMemoryPort):
        return
    if not _can_write(_memory_policy(task)):
        return
    try:
        memory.remember(
            task=task,
            run_id=run_id,
            observation=observation,
        )
    except Exception:  # noqa: BLE001 - memory cannot break observation recording
        return


def finalize_run_memory(
    memory: Any,
    *,
    task: TaskSpec | None,
    run_id: str,
    status: RunStatus | str,
    reason: Any,
    observations: Sequence[Observation],
) -> None:
    if task is None or isinstance(memory, NullMemoryPort):
        return
    if _status_value(status) != RunStatus.SUCCEEDED.value:
        return
    if not _can_write(_memory_policy(task)) or not memory_cross_run_allowed(task):
        return
    finalize = getattr(memory, "finalize_run", None)
    if not callable(finalize):
        return
    try:
        finalize(
            task=task,
            run_id=run_id,
            status=status,
            reason=reason,
            observations=tuple(observations),
        )
    except Exception:  # noqa: BLE001 - terminal handling cannot be broken by memory
        return
