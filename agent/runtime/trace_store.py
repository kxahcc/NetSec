"""Durable model-exchange trace storage backed by SQLite and ArtifactStore."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
from collections.abc import Mapping, Sequence
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from threading import RLock
from typing import Any

from netsec_runtime_v3_contracts import (
    ModelExchangeTrace,
    TraceCaptureStatus,
    TraceExchangeStatus,
    TraceInvocationContext,
    TraceRequestView,
    TraceResponseView,
    TraceSegment,
    TraceSegmentKind,
)

from agent.runtime.artifacts import ArtifactStore
from agent.verification.evidence_redaction import redact_evidence_text


DEFAULT_TRACE_SEGMENT_BYTES = 8 * 1024 * 1024


class TraceStoreError(RuntimeError):
    """Base error for durable trace capture and retrieval."""


class TraceExchangeConflict(TraceStoreError):
    """The same deterministic exchange id was reused with different content."""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _canonical_bytes(value: Any) -> bytes:
    if isinstance(value, bytes):
        return value
    if isinstance(value, str):
        return value.encode("utf-8")
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    ).encode("utf-8")


def _sha256(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


class ModelExchangeTraceStore:
    """Write-once request segments plus indexed exchange metadata.

    Trace data is observability state, never execution, evidence or terminal
    authority. Model calls can only be made durable when this store can record
    their request first.
    """

    def __init__(
        self,
        database: str | Path,
        *,
        artifacts: ArtifactStore,
        read_only: bool = False,
        max_segment_bytes: int = DEFAULT_TRACE_SEGMENT_BYTES,
        reference_runs: bool = True,
    ) -> None:
        self.path = Path(database)
        self.artifacts = artifacts
        self.read_only = bool(read_only)
        self.max_segment_bytes = max(1, int(max_segment_bytes))
        self.reference_runs = bool(reference_runs)
        self._lock = RLock()
        if self.read_only:
            if not self.path.is_file():
                raise FileNotFoundError(self.path)
        else:
            self.path.parent.mkdir(parents=True, exist_ok=True)
        self._schema_available = self._has_schema()
        if not self.read_only:
            self._initialize()
            self._schema_available = True

    @property
    def schema_available(self) -> bool:
        return self._schema_available

    def _connect(self) -> sqlite3.Connection:
        if self.read_only:
            connection = sqlite3.connect(
                self.path.resolve().as_uri() + "?mode=ro",
                uri=True,
                timeout=30,
                isolation_level=None,
            )
        else:
            connection = sqlite3.connect(
                self.path,
                timeout=30,
                isolation_level=None,
            )
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA busy_timeout=30000")
        connection.execute("PRAGMA foreign_keys=ON")
        return connection

    @contextmanager
    def _connection(self):
        connection = self._connect()
        try:
            yield connection
        finally:
            connection.close()

    def _has_schema(self) -> bool:
        if not self.path.is_file():
            return False
        try:
            with self._connection() as connection:
                rows = connection.execute(
                    """
                    SELECT name FROM sqlite_master
                    WHERE type = 'table'
                      AND name IN (
                        'runtime_v3_trace_exchanges',
                        'runtime_v3_trace_segments'
                      )
                    """
                ).fetchall()
        except sqlite3.Error:
            return False
        return len(rows) == 2

    def _initialize(self) -> None:
        run_reference = (
            """
                    ,
                    FOREIGN KEY (run_id)
                        REFERENCES runtime_v3_runs(run_id)
            """
            if self.reference_runs
            else ""
        )
        with self._lock, self._connection() as connection:
            connection.executescript(
                f"""
                CREATE TABLE IF NOT EXISTS runtime_v3_trace_exchanges (
                    exchange_id TEXT PRIMARY KEY,
                    trace_id TEXT NOT NULL,
                    run_id TEXT NOT NULL,
                    project_id TEXT NOT NULL DEFAULT '',
                    work_session_id TEXT NOT NULL DEFAULT '',
                    agent_instance_id TEXT NOT NULL,
                    parent_agent_instance_id TEXT NOT NULL DEFAULT '',
                    operation_id TEXT NOT NULL DEFAULT 'agent.decide',
                    step INTEGER NOT NULL DEFAULT 0,
                    attempt INTEGER NOT NULL DEFAULT 1,
                    role TEXT NOT NULL DEFAULT '',
                    provider_identity TEXT NOT NULL DEFAULT '',
                    model_identity TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL,
                    capture_status TEXT NOT NULL,
                    provider_request_id TEXT NOT NULL DEFAULT '',
                    error_code TEXT NOT NULL DEFAULT '',
                    error_summary TEXT NOT NULL DEFAULT '',
                    retryable INTEGER NOT NULL DEFAULT 0,
                    request_sha256 TEXT NOT NULL DEFAULT '',
                    response_sha256 TEXT NOT NULL DEFAULT '',
                    prompt_tokens INTEGER NOT NULL DEFAULT 0,
                    cached_prompt_tokens INTEGER NOT NULL DEFAULT 0,
                    completion_tokens INTEGER NOT NULL DEFAULT 0,
                    estimated_cost_usd REAL,
                    started_at TEXT NOT NULL,
                    completed_at TEXT,
                    metadata_json TEXT NOT NULL DEFAULT '{{}}'
                    {run_reference}
                );
                CREATE TABLE IF NOT EXISTS runtime_v3_trace_segments (
                    exchange_id TEXT NOT NULL,
                    position INTEGER NOT NULL,
                    kind TEXT NOT NULL,
                    label TEXT NOT NULL DEFAULT '',
                    artifact_id TEXT NOT NULL,
                    artifact_uri TEXT NOT NULL,
                    artifact_sha256 TEXT NOT NULL,
                    original_sha256 TEXT NOT NULL,
                    media_type TEXT NOT NULL DEFAULT '',
                    size_bytes INTEGER NOT NULL,
                    original_size_bytes INTEGER NOT NULL,
                    truncated INTEGER NOT NULL DEFAULT 0,
                    omitted INTEGER NOT NULL DEFAULT 0,
                    metadata_json TEXT NOT NULL DEFAULT '{{}}',
                    PRIMARY KEY (exchange_id, position),
                    FOREIGN KEY (exchange_id)
                        REFERENCES runtime_v3_trace_exchanges(exchange_id)
                        ON DELETE CASCADE
                );
                CREATE INDEX IF NOT EXISTS ix_trace_exchanges_run_started
                    ON runtime_v3_trace_exchanges(run_id, started_at DESC);
                CREATE INDEX IF NOT EXISTS ix_trace_exchanges_agent_step
                    ON runtime_v3_trace_exchanges(
                        agent_instance_id, step, attempt
                    );
                CREATE INDEX IF NOT EXISTS ix_trace_exchanges_status_error
                    ON runtime_v3_trace_exchanges(status, error_code);
                """
            )

    def close(self) -> None:
        # Connections are short-lived; no persistent handle is retained.
        return None

    def _capture_segment(
        self,
        *,
        exchange_id: str,
        position: int,
        kind: TraceSegmentKind,
        label: str,
        value: Any,
        media_type: str = "application/json",
        metadata: Mapping[str, Any] | None = None,
    ) -> TraceSegment:
        if self.read_only:
            raise TraceStoreError("read-only trace store cannot capture segments")
        original = _canonical_bytes(value)
        original_sha256 = _sha256(original)
        omitted = len(original) > self.max_segment_bytes
        if omitted:
            stored = _canonical_bytes(
                {
                    "_trace_omitted": True,
                    "original_sha256": original_sha256,
                    "original_size_bytes": len(original),
                }
            )
            media_type = "application/json"
        else:
            stored = original
        try:
            artifact = self.artifacts.write(
                stored,
                media_type=media_type,
                summary=f"Trace segment {label or kind.value}",
            )
        except (OSError, ValueError) as exc:
            raise TraceStoreError(
                f"trace segment persistence failed: {type(exc).__name__}"
            ) from exc
        return TraceSegment(
            exchange_id=exchange_id,
            position=int(position),
            kind=kind,
            label=str(label or "")[:240],
            artifact=artifact,
            original_sha256=original_sha256,
            original_size_bytes=len(original),
            truncated=omitted,
            omitted=omitted,
            metadata=dict(metadata or {}),
        )

    @staticmethod
    def _insert_segment(
        connection: sqlite3.Connection,
        segment: TraceSegment,
    ) -> None:
        connection.execute(
            """
            INSERT INTO runtime_v3_trace_segments (
                exchange_id, position, kind, label, artifact_id, artifact_uri,
                artifact_sha256, original_sha256, media_type, size_bytes,
                original_size_bytes, truncated, omitted, metadata_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                segment.exchange_id,
                segment.position,
                segment.kind.value,
                segment.label,
                segment.artifact.artifact_id,
                segment.artifact.uri,
                segment.artifact.sha256,
                segment.original_sha256,
                segment.artifact.media_type,
                segment.artifact.size,
                segment.original_size_bytes,
                int(segment.truncated),
                int(segment.omitted),
                json.dumps(
                    segment.metadata,
                    ensure_ascii=False,
                    sort_keys=True,
                    default=str,
                ),
            ),
        )

    @staticmethod
    def _segment_from_row(row: sqlite3.Row) -> TraceSegment:
        from netsec_runtime_v3_contracts import ArtifactRef

        return TraceSegment(
            exchange_id=row["exchange_id"],
            position=int(row["position"]),
            kind=TraceSegmentKind(row["kind"]),
            label=row["label"],
            artifact=ArtifactRef(
                artifact_id=row["artifact_id"],
                uri=row["artifact_uri"],
                sha256=row["artifact_sha256"],
                media_type=row["media_type"],
                size=int(row["size_bytes"]),
                summary="",
            ),
            original_sha256=row["original_sha256"],
            original_size_bytes=int(row["original_size_bytes"]),
            truncated=bool(row["truncated"]),
            omitted=bool(row["omitted"]),
            metadata=json.loads(row["metadata_json"] or "{}"),
        )

    @staticmethod
    def _exchange_from_row(
        row: sqlite3.Row,
        segments: Sequence[TraceSegment],
    ) -> ModelExchangeTrace:
        return ModelExchangeTrace(
            exchange_id=row["exchange_id"],
            trace_id=row["trace_id"],
            run_id=row["run_id"],
            project_id=row["project_id"],
            work_session_id=row["work_session_id"],
            agent_instance_id=row["agent_instance_id"],
            parent_agent_instance_id=row["parent_agent_instance_id"],
            operation_id=row["operation_id"],
            step=int(row["step"]),
            attempt=int(row["attempt"]),
            role=row["role"],
            provider_identity=row["provider_identity"],
            model_identity=row["model_identity"],
            status=TraceExchangeStatus(row["status"]),
            capture_status=TraceCaptureStatus(row["capture_status"]),
            provider_request_id=row["provider_request_id"],
            error_code=row["error_code"],
            error_summary=row["error_summary"],
            retryable=bool(row["retryable"]),
            request_sha256=row["request_sha256"],
            response_sha256=row["response_sha256"],
            prompt_tokens=int(row["prompt_tokens"]),
            cached_prompt_tokens=int(row["cached_prompt_tokens"]),
            completion_tokens=int(row["completion_tokens"]),
            estimated_cost_usd=(
                float(row["estimated_cost_usd"])
                if row["estimated_cost_usd"] is not None
                else None
            ),
            started_at=row["started_at"],
            completed_at=row["completed_at"],
            segments=tuple(segments),
            metadata=json.loads(row["metadata_json"] or "{}"),
        )

    def _segments_for_exchange(
        self,
        connection: sqlite3.Connection,
        exchange_id: str,
    ) -> tuple[TraceSegment, ...]:
        rows = connection.execute(
            """
            SELECT * FROM runtime_v3_trace_segments
            WHERE exchange_id = ?
            ORDER BY position, kind
            """,
            (exchange_id,),
        ).fetchall()
        return tuple(self._segment_from_row(row) for row in rows)

    def start_exchange(
        self,
        context: TraceInvocationContext,
        *,
        messages: Sequence[Mapping[str, Any]],
        request_options: Mapping[str, Any],
        provider_identity: str,
        model_identity: str,
        metadata: Mapping[str, Any] | None = None,
    ) -> ModelExchangeTrace:
        if self.read_only:
            raise TraceStoreError("read-only trace store cannot start exchanges")
        normalized_messages = [dict(item) for item in messages]
        normalized_options = dict(request_options)
        request_sha256 = _sha256(
            _canonical_bytes(
                {
                    "messages": normalized_messages,
                    "request_options": normalized_options,
                }
            )
        )
        exchange_id = f"exchange-{uuid.uuid4().hex[:24]}"
        existing = self.get_exchange(exchange_id)
        if existing is not None:
            if existing.request_sha256 != request_sha256:
                raise TraceExchangeConflict(
                    f"exchange {exchange_id} already has a different request"
                )
            return existing

        segments: list[TraceSegment] = []
        for index, message in enumerate(normalized_messages):
            role = str(message.get("role") or "unknown")
            segments.append(
                self._capture_segment(
                    exchange_id=exchange_id,
                    position=len(segments),
                    kind=TraceSegmentKind.MESSAGE,
                    label=f"message[{index}]:{role}",
                    value=message,
                    metadata={"message_index": index, "role": role},
                )
            )
        tools = normalized_options.pop("tools", None)
        if tools is not None:
            segments.append(
                self._capture_segment(
                    exchange_id=exchange_id,
                    position=len(segments),
                    kind=TraceSegmentKind.TOOL_CATALOG,
                    label="tools",
                    value=tools,
                )
            )
        segments.append(
            self._capture_segment(
                exchange_id=exchange_id,
                position=len(segments),
                kind=TraceSegmentKind.REQUEST_OPTIONS,
                label="request_options",
                value=normalized_options,
            )
        )
        capture_status = (
            TraceCaptureStatus.INCOMPLETE
            if any(segment.omitted for segment in segments)
            else TraceCaptureStatus.COMPLETE
        )
        exchange = ModelExchangeTrace(
            exchange_id=exchange_id,
            trace_id=context.trace_id,
            run_id=context.run_id,
            project_id=context.project_id,
            work_session_id=context.work_session_id,
            agent_instance_id=context.agent_instance_id,
            parent_agent_instance_id=context.parent_agent_instance_id,
            operation_id=context.operation_id,
            step=context.step,
            attempt=context.attempt,
            role=context.role,
            provider_identity=str(provider_identity or ""),
            model_identity=str(model_identity or ""),
            status=TraceExchangeStatus.PENDING,
            capture_status=capture_status,
            request_sha256=request_sha256,
            segments=tuple(segments),
            metadata={
                **dict(metadata or {}),
                "operation_id": context.operation_id,
                "message_count": len(normalized_messages),
                "tool_count": len(tools) if isinstance(tools, Sequence) else 0,
            },
        )
        with self._lock, self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                existing_row = connection.execute(
                    """
                    SELECT request_sha256 FROM runtime_v3_trace_exchanges
                    WHERE exchange_id = ?
                    """,
                    (exchange_id,),
                ).fetchone()
                if existing_row is not None:
                    connection.rollback()
                    if existing_row["request_sha256"] != request_sha256:
                        raise TraceExchangeConflict(
                            f"exchange {exchange_id} already has a different request"
                        )
                    return self.get_exchange(exchange_id) or exchange
                connection.execute(
                    """
                    INSERT INTO runtime_v3_trace_exchanges (
                        exchange_id, trace_id, run_id, project_id,
                        work_session_id, agent_instance_id,
                        parent_agent_instance_id, operation_id, step, attempt,
                        role, provider_identity, model_identity, status,
                        capture_status, request_sha256, started_at,
                        metadata_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                              ?, ?, ?)
                    """,
                    (
                        exchange.exchange_id,
                        exchange.trace_id,
                        exchange.run_id,
                        exchange.project_id,
                        exchange.work_session_id,
                        exchange.agent_instance_id,
                        exchange.parent_agent_instance_id,
                        context.operation_id,
                        exchange.step,
                        exchange.attempt,
                        exchange.role,
                        exchange.provider_identity,
                        exchange.model_identity,
                        exchange.status.value,
                        exchange.capture_status.value,
                        exchange.request_sha256,
                        exchange.started_at.isoformat(),
                        json.dumps(
                            exchange.metadata,
                            ensure_ascii=False,
                            sort_keys=True,
                            default=str,
                        ),
                    ),
                )
                for segment in exchange.segments:
                    self._insert_segment(connection, segment)
                connection.commit()
            except Exception:
                if connection.in_transaction:
                    connection.rollback()
                raise
        return exchange

    def complete_exchange(
        self,
        exchange_id: str,
        *,
        response: Mapping[str, Any],
        usage: Mapping[str, Any] | None = None,
        provider_request_id: str = "",
        metadata: Mapping[str, Any] | None = None,
    ) -> ModelExchangeTrace:
        if self.read_only:
            raise TraceStoreError("read-only trace store cannot complete exchanges")
        existing = self.get_exchange(exchange_id)
        if existing is None:
            raise KeyError(exchange_id)
        if existing.status is TraceExchangeStatus.FAILED:
            raise TraceExchangeErrorState(
                f"exchange {exchange_id} is already failed"
            )
        position = (
            max((segment.position for segment in existing.segments), default=-1)
            + 1
        )
        response_segment = self._capture_segment(
            exchange_id=exchange_id,
            position=position,
            kind=TraceSegmentKind.PROVIDER_RESPONSE,
            label="provider_response",
            value=dict(response),
        )
        usage_payload = dict(usage or {})

        def token(key: str) -> int:
            value = usage_payload.get(key)
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                return 0
            return max(0, int(value))

        raw_cost = usage_payload.get("estimated_cost_usd")
        cost = (
            max(0.0, float(raw_cost))
            if isinstance(raw_cost, (int, float))
            and not isinstance(raw_cost, bool)
            else existing.estimated_cost_usd
        )
        capture_status = (
            TraceCaptureStatus.INCOMPLETE
            if existing.capture_status is TraceCaptureStatus.INCOMPLETE
            or response_segment.omitted
            else TraceCaptureStatus.COMPLETE
        )
        merged_metadata = {**existing.metadata, **dict(metadata or {})}
        with self._lock, self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                self._insert_segment(connection, response_segment)
                connection.execute(
                    """
                    UPDATE runtime_v3_trace_exchanges SET
                        status = ?, capture_status = ?, provider_request_id = ?,
                        response_sha256 = ?, prompt_tokens = ?,
                        cached_prompt_tokens = ?, completion_tokens = ?,
                        estimated_cost_usd = ?, completed_at = ?,
                        metadata_json = ?
                    WHERE exchange_id = ?
                    """,
                    (
                        TraceExchangeStatus.COMPLETED.value,
                        capture_status.value,
                        str(provider_request_id or ""),
                        response_segment.original_sha256,
                        token("prompt_tokens"),
                        token("cached_prompt_tokens"),
                        token("completion_tokens"),
                        cost,
                        _now(),
                        json.dumps(
                            merged_metadata,
                            ensure_ascii=False,
                            sort_keys=True,
                            default=str,
                        ),
                        exchange_id,
                    ),
                )
                connection.commit()
            except Exception:
                connection.rollback()
                raise
        return self.get_exchange(exchange_id) or existing.model_copy(
            update={
                "status": TraceExchangeStatus.COMPLETED,
                "capture_status": capture_status,
            }
        )

    def fail_exchange(
        self,
        exchange_id: str,
        *,
        error_code: str,
        error_summary: str,
        retryable: bool = False,
        provider_request_id: str = "",
        metadata: Mapping[str, Any] | None = None,
    ) -> ModelExchangeTrace:
        if self.read_only:
            raise TraceStoreError("read-only trace store cannot fail exchanges")
        existing = self.get_exchange(exchange_id)
        if existing is None:
            raise KeyError(exchange_id)
        merged_metadata = {**existing.metadata, **dict(metadata or {})}
        safe_summary = redact_evidence_text(
            error_summary,
            1000,
            preserve_flags=False,
        )
        with self._lock, self._connection() as connection:
            connection.execute(
                """
                UPDATE runtime_v3_trace_exchanges SET
                    status = ?, error_code = ?, error_summary = ?,
                    retryable = ?, provider_request_id = ?, completed_at = ?,
                    metadata_json = ?
                WHERE exchange_id = ?
                """,
                (
                    TraceExchangeStatus.FAILED.value,
                    str(error_code or "")[:120],
                    safe_summary,
                    int(bool(retryable)),
                    str(provider_request_id or ""),
                    _now(),
                    json.dumps(
                        merged_metadata,
                        ensure_ascii=False,
                        sort_keys=True,
                        default=str,
                    ),
                    exchange_id,
                ),
            )
        return self.get_exchange(exchange_id) or existing.model_copy(
            update={
                "status": TraceExchangeStatus.FAILED,
                "error_code": str(error_code or "")[:120],
                "error_summary": safe_summary,
                "retryable": bool(retryable),
            }
        )

    def get_exchange(self, exchange_id: str) -> ModelExchangeTrace | None:
        if not self._schema_available:
            return None
        with self._connection() as connection:
            row = connection.execute(
                """
                SELECT * FROM runtime_v3_trace_exchanges
                WHERE exchange_id = ?
                """,
                (exchange_id,),
            ).fetchone()
            if row is None:
                return None
            segments = self._segments_for_exchange(connection, exchange_id)
        return self._exchange_from_row(row, segments)

    def list_exchanges(
        self,
        *,
        run_id: str | None = None,
        project_id: str | None = None,
        work_session_id: str | None = None,
        agent_instance_id: str | None = None,
        role: str | None = None,
        provider_identity: str | None = None,
        model_identity: str | None = None,
        status: TraceExchangeStatus | str | None = None,
        error_code: str | None = None,
        step: int | None = None,
        before_started_at: str | None = None,
        before_exchange_id: str | None = None,
        limit: int = 100,
    ) -> tuple[ModelExchangeTrace, ...]:
        if not self._schema_available:
            return ()
        clauses: list[str] = []
        parameters: list[Any] = []
        filters = (
            ("run_id", "=", run_id),
            ("project_id", "=", project_id),
            ("work_session_id", "=", work_session_id),
            ("agent_instance_id", "=", agent_instance_id),
            ("role", "=", role),
            ("provider_identity", "=", provider_identity),
            ("model_identity", "=", model_identity),
            (
                "status",
                "=",
                str(getattr(status, "value", status) or "")
                if status is not None
                else None,
            ),
            ("error_code", "=", error_code),
            ("step", "=", step),
        )
        for column, operator, value in filters:
            if value is None:
                continue
            clauses.append(f"{column} {operator} ?")
            parameters.append(value)
        if before_started_at and before_exchange_id:
            clauses.append(
                "("
                "julianday(started_at) < julianday(?) OR "
                "(julianday(started_at) = julianday(?) "
                "AND exchange_id < ?)"
                ")"
            )
            parameters.extend(
                (
                    before_started_at,
                    before_started_at,
                    before_exchange_id,
                )
            )
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        bounded_limit = max(1, min(int(limit), 500))
        with self._connection() as connection:
            rows = connection.execute(
                f"""
                SELECT * FROM runtime_v3_trace_exchanges
                {where}
                ORDER BY started_at DESC, exchange_id DESC
                LIMIT ?
                """,
                (*parameters, bounded_limit),
            ).fetchall()
            if not rows:
                return ()
            exchange_ids = [str(row["exchange_id"]) for row in rows]
            placeholders = ",".join("?" for _ in exchange_ids)
            segment_rows = connection.execute(
                f"""
                SELECT * FROM runtime_v3_trace_segments
                WHERE exchange_id IN ({placeholders})
                ORDER BY exchange_id, position, kind
                """,
                exchange_ids,
            ).fetchall()
        segments_by_exchange: dict[str, list[TraceSegment]] = {
            exchange_id: [] for exchange_id in exchange_ids
        }
        for row in segment_rows:
            segments_by_exchange[str(row["exchange_id"])].append(
                self._segment_from_row(row)
            )
        return tuple(
            self._exchange_from_row(
                row,
                segments_by_exchange[str(row["exchange_id"])],
            )
            for row in rows
        )

    def facets(self, run_id: str) -> dict[str, list[dict[str, Any]]]:
        if not self._schema_available:
            return {
                "agents": [],
                "roles": [],
                "providers": [],
                "models": [],
                "statuses": [],
                "error_codes": [],
                "steps": [],
            }
        fields = (
            ("agents", "agent_instance_id"),
            ("roles", "role"),
            ("providers", "provider_identity"),
            ("models", "model_identity"),
            ("statuses", "status"),
            ("error_codes", "error_code"),
            ("steps", "step"),
        )
        result: dict[str, list[dict[str, Any]]] = {}
        with self._connection() as connection:
            for key, column in fields:
                rows = connection.execute(
                    f"""
                    SELECT {column} AS value, COUNT(*) AS count
                    FROM runtime_v3_trace_exchanges
                    WHERE run_id = ? AND CAST({column} AS TEXT) != ''
                    GROUP BY {column}
                    ORDER BY count DESC, value ASC
                    """,
                    (run_id,),
                ).fetchall()
                result[key] = [
                    {"value": row["value"], "count": int(row["count"])}
                    for row in rows
                ]
        return result

    def _segment_payload(self, segment: TraceSegment) -> Any | None:
        if segment.omitted or segment.truncated:
            return None
        try:
            content = self.artifacts.read(segment.artifact)
            return json.loads(content.decode("utf-8"))
        except (OSError, UnicodeDecodeError, ValueError):
            return None

    def load_request(self, exchange_id: str) -> TraceRequestView:
        exchange = self.get_exchange(exchange_id)
        if exchange is None:
            raise KeyError(exchange_id)
        messages: list[dict[str, Any]] = []
        options: dict[str, Any] = {}
        missing: list[int] = []
        truncated = False
        for segment in sorted(exchange.segments, key=lambda item: item.position):
            if segment.kind is TraceSegmentKind.PROVIDER_RESPONSE:
                continue
            truncated = truncated or segment.truncated or segment.omitted
            payload = self._segment_payload(segment)
            if payload is None:
                missing.append(segment.position)
                continue
            if segment.kind is TraceSegmentKind.MESSAGE:
                if not isinstance(payload, dict):
                    missing.append(segment.position)
                    continue
                messages.append(dict(payload))
            elif segment.kind is TraceSegmentKind.TOOL_CATALOG:
                options["tools"] = payload
            elif segment.kind is TraceSegmentKind.REQUEST_OPTIONS:
                if isinstance(payload, dict):
                    options.update(payload)
                else:
                    missing.append(segment.position)
        return TraceRequestView(
            exchange_id=exchange_id,
            messages=tuple(messages),
            request_options=options,
            complete=not missing and not truncated,
            truncated=truncated,
            missing_positions=tuple(missing),
        )

    def load_response(self, exchange_id: str) -> TraceResponseView:
        exchange = self.get_exchange(exchange_id)
        if exchange is None:
            raise KeyError(exchange_id)
        responses = [
            segment
            for segment in exchange.segments
            if segment.kind is TraceSegmentKind.PROVIDER_RESPONSE
        ]
        if not responses:
            return TraceResponseView(
                exchange_id=exchange_id,
                complete=False,
                missing_segment=True,
            )
        segment = max(responses, key=lambda item: item.position)
        payload = self._segment_payload(segment)
        return TraceResponseView(
            exchange_id=exchange_id,
            payload=payload if isinstance(payload, dict) else None,
            complete=isinstance(payload, dict)
            and not segment.truncated
            and not segment.omitted,
            truncated=segment.truncated or segment.omitted,
            missing_segment=not isinstance(payload, dict),
        )


class TraceExchangeErrorState(TraceStoreError):
    """An already failed exchange cannot transition to completed."""


__all__ = [
    "DEFAULT_TRACE_SEGMENT_BYTES",
    "ModelExchangeTraceStore",
    "TraceExchangeConflict",
    "TraceExchangeErrorState",
    "TraceStoreError",
]
