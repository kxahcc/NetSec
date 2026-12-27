from __future__ import annotations

import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

from netsec_runtime_v3_contracts import (
    MemoryAuditAction,
    MemoryLayer,
    MemoryRecord,
)

from agent.verification.evidence_redaction import redact_evidence_text


_MEMORY_TABLE = "runtime_v3_memory"
_AUDIT_TABLE = "runtime_v3_memory_audit"


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(value: datetime | None) -> str:
    return value.astimezone(timezone.utc).isoformat(timespec="microseconds") if value else ""


def _parse_datetime(value: Any, *, fallback: datetime) -> datetime:
    text = str(value or "").strip()
    if not text:
        return fallback
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return fallback
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _bounded_text(value: Any, limit: int) -> str:
    return redact_evidence_text(str(value or ""), limit)


def _target_matches(record: MemoryRecord, target_key: str) -> bool:
    return not target_key or not record.target or record.target == target_key


def _active(record: MemoryRecord, *, now: datetime, include_deleted: bool) -> bool:
    if not include_deleted and record.deleted_at is not None:
        return False
    if (
        record.deleted_at is None
        and record.expires_at is not None
        and record.expires_at <= now
    ):
        return False
    return True


def scrubbed_memory_record(
    record: MemoryRecord,
    *,
    now: datetime,
    reason: str,
) -> MemoryRecord:
    return record.model_copy(
        update={
            "summary": "",
            "target": "",
            "confidence": 0.0,
            "source_kind": "redacted",
            "source_ref": "",
            "source_run_id": "",
            "source_observation_id": "",
            "source_agent_instance_id": "",
            "source_evidence_ids": (),
            "artifact_refs": (),
            "run_id": "",
            "agent_instance_id": "",
            "task_id": "",
            "promoted_at": None,
            "promoted_by": "",
            "promotion_reason": "",
            "updated_at": now,
            "deleted_at": now,
            "deletion_reason": _bounded_text(reason, 160),
        }
    )


class _InMemoryBackend:
    def __init__(self) -> None:
        self._records: dict[str, MemoryRecord] = {}
        self._audit: list[dict[str, Any]] = []
        self._next_audit_id = 1
        self._lock = threading.RLock()

    def _append_audit(
        self,
        record: MemoryRecord,
        *,
        action: MemoryAuditAction,
        actor: str,
        reason: str,
        occurred_at: datetime,
    ) -> None:
        self._audit.append(
            {
                "audit_id": self._next_audit_id,
                "memory_id": record.memory_id,
                "layer": record.layer.value,
                "scope_key": record.scope_key,
                "action": action.value,
                "actor": _bounded_text(actor, 80) or "platform",
                "reason": _bounded_text(reason, 240),
                "occurred_at": _iso(occurred_at),
            }
        )
        self._next_audit_id += 1

    def insert(
        self,
        record: MemoryRecord,
        *,
        action: MemoryAuditAction,
        actor: str,
        reason: str,
        occurred_at: datetime,
    ) -> bool:
        with self._lock:
            if record.memory_id in self._records:
                return False
            self._records[record.memory_id] = record
            self._append_audit(
                record,
                action=action,
                actor=actor,
                reason=reason,
                occurred_at=occurred_at,
            )
            return True

    def get(self, memory_id: str) -> MemoryRecord | None:
        with self._lock:
            return self._records.get(memory_id)

    def update(
        self,
        record: MemoryRecord,
        *,
        action: MemoryAuditAction,
        actor: str,
        reason: str,
        occurred_at: datetime,
    ) -> bool:
        with self._lock:
            current = self._records.get(record.memory_id)
            if current is None or current.deleted_at is not None:
                return False
            self._records[record.memory_id] = record
            self._append_audit(
                record,
                action=action,
                actor=actor,
                reason=reason,
                occurred_at=occurred_at,
            )
            return True

    def select(
        self,
        *,
        layers: Sequence[MemoryLayer],
        scope_keys: Sequence[str],
        target_key: str,
        include_deleted: bool,
        now: datetime,
    ) -> list[MemoryRecord]:
        layer_set = set(layers)
        scope_set = set(scope_keys)
        with self._lock:
            rows = [record for record in self._records.values()]
        return [
            record
            for record in rows
            if record.layer in layer_set
            and record.scope_key in scope_set
            and _target_matches(record, target_key)
            and _active(record, now=now, include_deleted=include_deleted)
        ]

    def select_project(
        self,
        *,
        project_id: str,
        work_session_id: str = "",
        layers: Sequence[MemoryLayer] = (),
        include_deleted: bool = False,
        now: datetime,
    ) -> list[MemoryRecord]:
        layer_set = set(layers)
        with self._lock:
            rows = [record for record in self._records.values()]
        return [
            record
            for record in rows
            if record.project_id == project_id
            and (not work_session_id or record.work_session_id == work_session_id)
            and (not layer_set or record.layer in layer_set)
            and _active(record, now=now, include_deleted=include_deleted)
        ]

    def expire_due(self, now: datetime) -> int:
        with self._lock:
            due = [
                record
                for record in self._records.values()
                if record.deleted_at is None
                and record.expires_at is not None
                and record.expires_at <= now
            ]
            count = 0
            for record in due:
                scrubbed = scrubbed_memory_record(record, now=now, reason="expired")
                self._records[record.memory_id] = scrubbed
                self._append_audit(
                    scrubbed,
                    action=MemoryAuditAction.EXPIRED,
                    actor="platform",
                    reason="expired",
                    occurred_at=now,
                )
                count += 1
            return count

    def audit_log(self, *, memory_id: str = "", limit: int = 200) -> tuple[dict[str, Any], ...]:
        with self._lock:
            rows = [
                dict(row)
                for row in reversed(self._audit)
                if not memory_id or row["memory_id"] == memory_id
            ]
        return tuple(rows[: max(0, limit)])


class _SQLiteBackend:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        with self._connection() as connection:
            self._ensure_schema(connection)

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=30)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA secure_delete = ON")
        return connection

    @contextmanager
    def _connection(self):
        connection = self._connect()
        try:
            with connection:
                yield connection
        finally:
            connection.close()

    @staticmethod
    def _create_memory_table(connection: sqlite3.Connection) -> None:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS runtime_v3_memory (
                memory_id TEXT PRIMARY KEY,
                layer TEXT NOT NULL,
                scope_key TEXT NOT NULL,
                project_id TEXT NOT NULL,
                work_session_id TEXT NOT NULL,
                run_id TEXT NOT NULL,
                agent_instance_id TEXT NOT NULL,
                task_id TEXT NOT NULL,
                target TEXT NOT NULL,
                summary TEXT NOT NULL,
                trust_status TEXT NOT NULL,
                source_kind TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                expires_at TEXT,
                deleted_at TEXT,
                deletion_reason TEXT NOT NULL,
                record_json TEXT NOT NULL
            )
            """
        )

    @staticmethod
    def _create_audit_table(connection: sqlite3.Connection) -> None:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS runtime_v3_memory_audit (
                audit_id INTEGER PRIMARY KEY AUTOINCREMENT,
                memory_id TEXT NOT NULL,
                layer TEXT NOT NULL,
                scope_key TEXT NOT NULL,
                action TEXT NOT NULL,
                actor TEXT NOT NULL,
                reason TEXT NOT NULL,
                occurred_at TEXT NOT NULL
            )
            """
        )

    @staticmethod
    def _create_indexes(connection: sqlite3.Connection) -> None:
        connection.execute(
            "CREATE INDEX IF NOT EXISTS idx_runtime_v3_memory_lookup "
            "ON runtime_v3_memory(layer, scope_key, deleted_at, expires_at, created_at DESC)"
        )
        connection.execute(
            "CREATE INDEX IF NOT EXISTS idx_runtime_v3_memory_project "
            "ON runtime_v3_memory(project_id, work_session_id, layer, deleted_at)"
        )
        connection.execute(
            "CREATE INDEX IF NOT EXISTS idx_runtime_v3_memory_audit_memory "
            "ON runtime_v3_memory_audit(memory_id, occurred_at DESC)"
        )

    def _ensure_schema(self, connection: sqlite3.Connection) -> None:
        self._create_audit_table(connection)
        existing = connection.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='runtime_v3_memory'"
        ).fetchone()
        if existing is not None:
            columns = {
                str(row["name"])
                for row in connection.execute("PRAGMA table_info(runtime_v3_memory)")
            }
            if "record_json" not in columns:
                raise RuntimeError(
                    "unsupported retired runtime_v3_memory schema; "
                    "create a fresh Runtime V3 memory database"
                )
        self._create_memory_table(connection)
        self._create_indexes(connection)

    @staticmethod
    def _row_values(record: MemoryRecord) -> tuple[Any, ...]:
        return (
            record.memory_id,
            record.layer.value,
            record.scope_key,
            record.project_id,
            record.work_session_id,
            record.run_id,
            record.agent_instance_id,
            record.task_id,
            record.target,
            record.summary,
            record.trust_status.value,
            record.source_kind,
            _iso(record.created_at),
            _iso(record.updated_at),
            _iso(record.expires_at) or None,
            _iso(record.deleted_at) or None,
            record.deletion_reason,
            record.model_dump_json(),
        )

    def _write_record(
        self,
        connection: sqlite3.Connection,
        record: MemoryRecord,
        *,
        action: MemoryAuditAction,
        actor: str,
        reason: str,
        occurred_at: datetime,
        ignore_existing: bool,
    ) -> bool:
        verb = "INSERT OR IGNORE" if ignore_existing else "INSERT"
        cursor = connection.execute(
            f"""
            {verb} INTO runtime_v3_memory (
                memory_id, layer, scope_key, project_id, work_session_id,
                run_id, agent_instance_id, task_id, target, summary,
                trust_status, source_kind, created_at, updated_at, expires_at,
                deleted_at, deletion_reason, record_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            self._row_values(record),
        )
        if cursor.rowcount <= 0:
            return False
        self._append_audit(
            connection,
            record,
            action=action,
            actor=actor,
            reason=reason,
            occurred_at=occurred_at,
        )
        return True

    @staticmethod
    def _append_audit(
        connection: sqlite3.Connection,
        record: MemoryRecord,
        *,
        action: MemoryAuditAction,
        actor: str,
        reason: str,
        occurred_at: datetime,
    ) -> None:
        connection.execute(
            """
            INSERT INTO runtime_v3_memory_audit
                (memory_id, layer, scope_key, action, actor, reason, occurred_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                record.memory_id,
                record.layer.value,
                record.scope_key,
                action.value,
                _bounded_text(actor, 80) or "platform",
                _bounded_text(reason, 240),
                _iso(occurred_at),
            ),
        )

    def insert(
        self,
        record: MemoryRecord,
        *,
        action: MemoryAuditAction,
        actor: str,
        reason: str,
        occurred_at: datetime,
    ) -> bool:
        with self._lock, self._connection() as connection:
            return self._write_record(
                connection,
                record,
                action=action,
                actor=actor,
                reason=reason,
                occurred_at=occurred_at,
                ignore_existing=True,
            )

    def get(self, memory_id: str) -> MemoryRecord | None:
        with self._connection() as connection:
            row = connection.execute(
                "SELECT record_json FROM runtime_v3_memory WHERE memory_id = ?",
                (memory_id,),
            ).fetchone()
        return MemoryRecord.model_validate_json(row["record_json"]) if row else None

    def update(
        self,
        record: MemoryRecord,
        *,
        action: MemoryAuditAction,
        actor: str,
        reason: str,
        occurred_at: datetime,
    ) -> bool:
        with self._lock, self._connection() as connection:
            cursor = connection.execute(
                """
                UPDATE runtime_v3_memory
                SET layer = ?, scope_key = ?, project_id = ?, work_session_id = ?,
                    run_id = ?, agent_instance_id = ?, task_id = ?, target = ?,
                    summary = ?, trust_status = ?, source_kind = ?, created_at = ?,
                    updated_at = ?, expires_at = ?, deleted_at = ?,
                    deletion_reason = ?, record_json = ?
                WHERE memory_id = ? AND deleted_at IS NULL
                """,
                (
                    record.layer.value,
                    record.scope_key,
                    record.project_id,
                    record.work_session_id,
                    record.run_id,
                    record.agent_instance_id,
                    record.task_id,
                    record.target,
                    record.summary,
                    record.trust_status.value,
                    record.source_kind,
                    _iso(record.created_at),
                    _iso(record.updated_at),
                    _iso(record.expires_at) or None,
                    _iso(record.deleted_at) or None,
                    record.deletion_reason,
                    record.model_dump_json(),
                    record.memory_id,
                ),
            )
            if cursor.rowcount <= 0:
                return False
            self._append_audit(
                connection,
                record,
                action=action,
                actor=actor,
                reason=reason,
                occurred_at=occurred_at,
            )
            return True

    def select(
        self,
        *,
        layers: Sequence[MemoryLayer],
        scope_keys: Sequence[str],
        target_key: str,
        include_deleted: bool,
        now: datetime,
    ) -> list[MemoryRecord]:
        layer_list = tuple(dict.fromkeys(layers))
        scope_list = tuple(dict.fromkeys(scope_keys))
        if not layer_list or not scope_list:
            return []
        clauses: list[str] = []
        params: list[Any] = []
        for layer in layer_list:
            for scope_key in scope_list:
                clauses.append("(layer = ? AND scope_key = ?)")
                params.extend((layer.value, scope_key))
        visibility = ""
        if not include_deleted:
            visibility = "AND deleted_at IS NULL AND (expires_at IS NULL OR expires_at > ?)"
            params.append(_iso(now))
        query = (
            "SELECT record_json FROM runtime_v3_memory WHERE ("
            + " OR ".join(clauses)
            + ") "
            + visibility
            + " ORDER BY created_at DESC LIMIT 2048"
        )
        with self._connection() as connection:
            rows = connection.execute(query, tuple(params)).fetchall()
        records = [MemoryRecord.model_validate_json(row["record_json"]) for row in rows]
        return [
            record
            for record in records
            if _target_matches(record, target_key)
            and _active(record, now=now, include_deleted=include_deleted)
        ]

    def select_project(
        self,
        *,
        project_id: str,
        work_session_id: str = "",
        layers: Sequence[MemoryLayer] = (),
        include_deleted: bool = False,
        now: datetime,
    ) -> list[MemoryRecord]:
        layer_list = tuple(dict.fromkeys(layers))
        clauses = ["project_id = ?"]
        params: list[Any] = [project_id]
        if work_session_id:
            clauses.append("work_session_id = ?")
            params.append(work_session_id)
        if layer_list:
            clauses.append("layer IN (" + ",".join("?" for _ in layer_list) + ")")
            params.extend(layer.value for layer in layer_list)
        if not include_deleted:
            clauses.append("deleted_at IS NULL")
            clauses.append("(expires_at IS NULL OR expires_at > ?)")
            params.append(_iso(now))
        query = (
            "SELECT record_json FROM runtime_v3_memory WHERE "
            + " AND ".join(clauses)
            + " ORDER BY created_at DESC LIMIT 2048"
        )
        with self._connection() as connection:
            rows = connection.execute(query, tuple(params)).fetchall()
        records = [MemoryRecord.model_validate_json(row["record_json"]) for row in rows]
        return [
            record
            for record in records
            if _active(record, now=now, include_deleted=include_deleted)
        ]

    def expire_due(self, now: datetime) -> int:
        with self._lock, self._connection() as connection:
            rows = connection.execute(
                """
                SELECT record_json FROM runtime_v3_memory
                WHERE deleted_at IS NULL AND expires_at IS NOT NULL AND expires_at <= ?
                """,
                (_iso(now),),
            ).fetchall()
            count = 0
            for row in rows:
                record = MemoryRecord.model_validate_json(row["record_json"])
                scrubbed = scrubbed_memory_record(record, now=now, reason="expired")
                if self._update_scrubbed(connection, scrubbed):
                    self._append_audit(
                        connection,
                        scrubbed,
                        action=MemoryAuditAction.EXPIRED,
                        actor="platform",
                        reason="expired",
                        occurred_at=now,
                    )
                    count += 1
            return count

    @staticmethod
    def _update_scrubbed(
        connection: sqlite3.Connection,
        record: MemoryRecord,
    ) -> bool:
        cursor = connection.execute(
            """
            UPDATE runtime_v3_memory
            SET target = ?, summary = ?, updated_at = ?, deleted_at = ?,
                deletion_reason = ?, record_json = ?
            WHERE memory_id = ? AND deleted_at IS NULL
            """,
            (
                record.target,
                record.summary,
                _iso(record.updated_at),
                _iso(record.deleted_at) or None,
                record.deletion_reason,
                record.model_dump_json(),
                record.memory_id,
            ),
        )
        return cursor.rowcount > 0

    def audit_log(self, *, memory_id: str = "", limit: int = 200) -> tuple[dict[str, Any], ...]:
        with self._connection() as connection:
            if memory_id:
                rows = connection.execute(
                    """
                    SELECT audit_id, memory_id, layer, scope_key, action, actor, reason, occurred_at
                    FROM runtime_v3_memory_audit
                    WHERE memory_id = ?
                    ORDER BY audit_id DESC LIMIT ?
                    """,
                    (memory_id, max(0, limit)),
                ).fetchall()
            else:
                rows = connection.execute(
                    """
                    SELECT audit_id, memory_id, layer, scope_key, action, actor, reason, occurred_at
                    FROM runtime_v3_memory_audit
                    ORDER BY audit_id DESC LIMIT ?
                    """,
                    (max(0, limit),),
                ).fetchall()
        return tuple(dict(row) for row in rows)
