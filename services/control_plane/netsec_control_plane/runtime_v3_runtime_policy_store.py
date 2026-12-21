"""SQLite persistence for V4.5 runtime policy, audit and local notifications."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from uuid import uuid4

from .runtime_v3_runtime_policy_models import (
    NotificationRecord,
    RuntimePolicyAuditRecord,
    RuntimePolicyDocument,
    RuntimePolicyRecord,
)


RUNTIME_POLICY_SCHEMA = """
CREATE TABLE IF NOT EXISTS runtime_v3_runtime_policy (
    policy_key TEXT PRIMARY KEY,
    document_json TEXT NOT NULL,
    revision INTEGER NOT NULL,
    updated_at TEXT NOT NULL,
    updated_by TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS runtime_v3_runtime_policy_audit (
    audit_id TEXT PRIMARY KEY,
    revision INTEGER NOT NULL,
    actor_id TEXT NOT NULL,
    reason TEXT NOT NULL,
    before_json TEXT NOT NULL,
    after_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_runtime_v3_policy_audit_created
    ON runtime_v3_runtime_policy_audit(created_at DESC, revision DESC);
"""


NOTIFICATION_SCHEMA = """
CREATE TABLE IF NOT EXISTS runtime_v3_notifications (
    notification_id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL DEFAULT '',
    run_id TEXT NOT NULL,
    event_kind TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    message TEXT NOT NULL,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    read_at TEXT,
    dedupe_key TEXT NOT NULL UNIQUE
);

CREATE INDEX IF NOT EXISTS idx_runtime_v3_notifications_created
    ON runtime_v3_notifications(created_at DESC, notification_id DESC);

CREATE INDEX IF NOT EXISTS idx_runtime_v3_notifications_unread
    ON runtime_v3_notifications(read_at, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_runtime_v3_notifications_project
    ON runtime_v3_notifications(project_id, created_at DESC);
"""


class RuntimePolicyRevisionConflict(ValueError):
    pass


def _parse_datetime(value: str) -> datetime:
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


class RuntimeV3RuntimePolicyStoreMixin:
    _connection: object
    _lock: object

    @staticmethod
    def _policy_record_from_row(row: sqlite3.Row) -> RuntimePolicyRecord:
        return RuntimePolicyRecord(
            document=RuntimePolicyDocument.model_validate_json(
                str(row["document_json"])
            ),
            revision=int(row["revision"]),
            source="runtime_config",
            updated_at=_parse_datetime(str(row["updated_at"])),
            updated_by=str(row["updated_by"]),
        )

    def read_runtime_policy(self) -> RuntimePolicyRecord | None:
        with self._connection() as connection:  # type: ignore[attr-defined]
            row = connection.execute(
                "SELECT * FROM runtime_v3_runtime_policy "
                "WHERE policy_key = 'current'"
            ).fetchone()
        return self._policy_record_from_row(row) if row is not None else None

    def write_runtime_policy(
        self,
        document: RuntimePolicyDocument,
        *,
        previous: RuntimePolicyDocument,
        actor_id: str,
        reason: str,
        expected_revision: int | None,
        now: datetime,
    ) -> tuple[RuntimePolicyRecord, RuntimePolicyAuditRecord]:
        stamp = now.astimezone(timezone.utc).isoformat()
        document_json = document.model_dump_json()
        before_json = previous.model_dump_json()
        audit_id = f"pol-audit-{uuid4().hex}"
        with self._lock, self._connection() as connection:  # type: ignore[attr-defined]
            connection.execute("BEGIN IMMEDIATE")
            try:
                row = connection.execute(
                    "SELECT * FROM runtime_v3_runtime_policy "
                    "WHERE policy_key = 'current'"
                ).fetchone()
                current_revision = int(row["revision"]) if row is not None else 0
                if (
                    expected_revision is not None
                    and int(expected_revision) != current_revision
                ):
                    raise RuntimePolicyRevisionConflict(
                        "runtime policy changed; reload before saving"
                    )
                new_revision = current_revision + 1
                connection.execute(
                    """
                    INSERT INTO runtime_v3_runtime_policy
                        (policy_key, document_json, revision, updated_at, updated_by)
                    VALUES ('current', ?, ?, ?, ?)
                    ON CONFLICT(policy_key) DO UPDATE SET
                        document_json = excluded.document_json,
                        revision = excluded.revision,
                        updated_at = excluded.updated_at,
                        updated_by = excluded.updated_by
                    """,
                    (document_json, new_revision, stamp, actor_id),
                )
                connection.execute(
                    """
                    INSERT INTO runtime_v3_runtime_policy_audit
                        (audit_id, revision, actor_id, reason, before_json, after_json, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        audit_id,
                        new_revision,
                        actor_id,
                        reason,
                        before_json,
                        document_json,
                        stamp,
                    ),
                )
                connection.commit()
            except Exception:
                connection.rollback()
                raise
        record = RuntimePolicyRecord(
            document=document,
            revision=new_revision,
            source="runtime_config",
            updated_at=now,
            updated_by=actor_id,
        )
        audit = RuntimePolicyAuditRecord(
            audit_id=audit_id,
            revision=new_revision,
            actor_id=actor_id,
            reason=reason,
            before=previous,
            after=document,
            created_at=now,
        )
        return record, audit

    def list_runtime_policy_audit(
        self,
        *,
        limit: int = 20,
    ) -> tuple[RuntimePolicyAuditRecord, ...]:
        with self._connection() as connection:  # type: ignore[attr-defined]
            rows = connection.execute(
                """
                SELECT * FROM runtime_v3_runtime_policy_audit
                ORDER BY revision DESC, created_at DESC
                LIMIT ?
                """,
                (max(1, min(int(limit), 200)),),
            ).fetchall()
        return tuple(
            RuntimePolicyAuditRecord(
                audit_id=str(row["audit_id"]),
                revision=int(row["revision"]),
                actor_id=str(row["actor_id"]),
                reason=str(row["reason"]),
                before=RuntimePolicyDocument.model_validate_json(
                    str(row["before_json"])
                ),
                after=RuntimePolicyDocument.model_validate_json(
                    str(row["after_json"])
                ),
                created_at=_parse_datetime(str(row["created_at"])),
            )
            for row in rows
        )

    @staticmethod
    def _notification_from_row(row: sqlite3.Row) -> NotificationRecord:
        metadata_raw = str(row["metadata_json"] or "{}")
        try:
            metadata = json.loads(metadata_raw)
        except json.JSONDecodeError:
            metadata = {}
        return NotificationRecord(
            notification_id=str(row["notification_id"]),
            project_id=str(row["project_id"] or ""),
            run_id=str(row["run_id"]),
            event_kind=str(row["event_kind"]),
            severity=str(row["severity"]),
            title=str(row["title"]),
            message=str(row["message"]),
            metadata=metadata if isinstance(metadata, dict) else {},
            created_at=_parse_datetime(str(row["created_at"])),
            read_at=(
                _parse_datetime(str(row["read_at"]))
                if row["read_at"] is not None
                else None
            ),
            dedupe_key=str(row["dedupe_key"]),
        )

    def insert_notification(
        self,
        record: NotificationRecord,
        *,
        retention_limit: int,
    ) -> NotificationRecord:
        with self._lock, self._connection() as connection:  # type: ignore[attr-defined]
            connection.execute("BEGIN IMMEDIATE")
            try:
                existing = connection.execute(
                    "SELECT * FROM runtime_v3_notifications WHERE dedupe_key = ?",
                    (record.dedupe_key,),
                ).fetchone()
                if existing is not None:
                    connection.commit()
                    return self._notification_from_row(existing)
                connection.execute(
                    """
                    INSERT INTO runtime_v3_notifications
                        (notification_id, project_id, run_id, event_kind, severity,
                         title, message, metadata_json, created_at, read_at, dedupe_key)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        record.notification_id,
                        record.project_id,
                        record.run_id,
                        record.event_kind,
                        record.severity,
                        record.title,
                        record.message,
                        json.dumps(
                            record.metadata,
                            ensure_ascii=False,
                            sort_keys=True,
                            separators=(",", ":"),
                        ),
                        record.created_at.astimezone(timezone.utc).isoformat(),
                        (
                            record.read_at.astimezone(timezone.utc).isoformat()
                            if record.read_at is not None
                            else None
                        ),
                        record.dedupe_key,
                    ),
                )
                limit = max(1, int(retention_limit))
                connection.execute(
                    """
                    DELETE FROM runtime_v3_notifications
                    WHERE notification_id IN (
                        SELECT notification_id
                        FROM runtime_v3_notifications
                        ORDER BY created_at DESC, notification_id DESC
                        LIMIT -1 OFFSET ?
                    )
                    """,
                    (limit,),
                )
                connection.commit()
            except sqlite3.IntegrityError:
                connection.rollback()
                existing = self.get_notification_by_dedupe(record.dedupe_key)
                if existing is not None:
                    return existing
                raise
            except Exception:
                connection.rollback()
                raise
        return record

    def get_notification(self, notification_id: str) -> NotificationRecord | None:
        with self._connection() as connection:  # type: ignore[attr-defined]
            row = connection.execute(
                "SELECT * FROM runtime_v3_notifications WHERE notification_id = ?",
                (notification_id,),
            ).fetchone()
        return self._notification_from_row(row) if row is not None else None

    def get_notification_by_dedupe(
        self,
        dedupe_key: str,
    ) -> NotificationRecord | None:
        with self._connection() as connection:  # type: ignore[attr-defined]
            row = connection.execute(
                "SELECT * FROM runtime_v3_notifications WHERE dedupe_key = ?",
                (dedupe_key,),
            ).fetchone()
        return self._notification_from_row(row) if row is not None else None

    def list_notifications(
        self,
        *,
        limit: int = 50,
        unread_only: bool = False,
    ) -> tuple[NotificationRecord, ...]:
        clause = "WHERE read_at IS NULL" if unread_only else ""
        with self._connection() as connection:  # type: ignore[attr-defined]
            rows = connection.execute(
                f"""
                SELECT * FROM runtime_v3_notifications
                {clause}
                ORDER BY created_at DESC, notification_id DESC
                LIMIT ?
                """,
                (max(1, min(int(limit), 500)),),
            ).fetchall()
        return tuple(self._notification_from_row(row) for row in rows)

    def notification_counts(self) -> tuple[int, int]:
        with self._connection() as connection:  # type: ignore[attr-defined]
            row = connection.execute(
                """
                SELECT COUNT(*) AS total_count,
                       SUM(CASE WHEN read_at IS NULL THEN 1 ELSE 0 END) AS unread_count
                FROM runtime_v3_notifications
                """
            ).fetchone()
        return (
            int(row["total_count"] or 0) if row is not None else 0,
            int(row["unread_count"] or 0) if row is not None else 0,
        )

    def mark_notification_read(
        self,
        notification_id: str,
        *,
        now: datetime,
    ) -> NotificationRecord | None:
        stamp = now.astimezone(timezone.utc).isoformat()
        with self._lock, self._connection() as connection:  # type: ignore[attr-defined]
            connection.execute(
                """
                UPDATE runtime_v3_notifications
                SET read_at = COALESCE(read_at, ?)
                WHERE notification_id = ?
                """,
                (stamp, notification_id),
            )
        return self.get_notification(notification_id)

    def mark_all_notifications_read(self, *, now: datetime) -> int:
        stamp = now.astimezone(timezone.utc).isoformat()
        with self._lock, self._connection() as connection:  # type: ignore[attr-defined]
            cursor = connection.execute(
                """
                UPDATE runtime_v3_notifications
                SET read_at = ?
                WHERE read_at IS NULL
                """,
                (stamp,),
            )
            return max(0, int(cursor.rowcount or 0))

    def trim_notifications(self, *, retention_limit: int) -> int:
        limit = max(1, int(retention_limit))
        with self._lock, self._connection() as connection:  # type: ignore[attr-defined]
            cursor = connection.execute(
                """
                DELETE FROM runtime_v3_notifications
                WHERE notification_id IN (
                    SELECT notification_id
                    FROM runtime_v3_notifications
                    ORDER BY created_at DESC, notification_id DESC
                    LIMIT -1 OFFSET ?
                )
                """,
                (limit,),
            )
            return max(0, int(cursor.rowcount or 0))


__all__ = [
    "NOTIFICATION_SCHEMA",
    "RUNTIME_POLICY_SCHEMA",
    "RuntimePolicyRevisionConflict",
    "RuntimeV3RuntimePolicyStoreMixin",
]
