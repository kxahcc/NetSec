"""SQLite persistence for V4.2 trigger rules, dispatches, audit and target locks."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from .runtime_v3_product_store_helpers import json_load, parse_dt
from .runtime_v3_product_utils import canonical_json
from .runtime_v3_trigger_models import (
    TriggerAuditEvent,
    TriggerConditionKind,
    TriggerDispatchRecord,
    TriggerDispatchStatus,
    TriggerRuleDefinition,
    TriggerRuleRecord,
)


TRIGGER_SCHEMA = """
CREATE TABLE IF NOT EXISTS runtime_v3_trigger_rules (
    rule_id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    work_item_id TEXT NOT NULL DEFAULT '',
    template_id TEXT NOT NULL DEFAULT '',
    condition_kind TEXT NOT NULL,
    interval_seconds INTEGER,
    event_type TEXT NOT NULL DEFAULT '',
    cooldown_seconds INTEGER NOT NULL DEFAULT 300,
    max_runs_per_day INTEGER NOT NULL DEFAULT 4,
    max_total_runs INTEGER NOT NULL DEFAULT 20,
    budget_tokens INTEGER NOT NULL DEFAULT 0,
    requires_confirmation INTEGER NOT NULL DEFAULT 1,
    stop_condition TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 0,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    next_run_at TEXT,
    last_enqueued_at TEXT,
    last_event_at TEXT,
    run_count_total INTEGER NOT NULL DEFAULT 0,
    run_count_day INTEGER NOT NULL DEFAULT 0,
    run_day_key TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    archived_at TEXT,
    revision INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS ix_rv3_trigger_rules_project
ON runtime_v3_trigger_rules(project_id, archived_at, updated_at DESC);

CREATE TABLE IF NOT EXISTS runtime_v3_trigger_dispatches (
    dispatch_id TEXT PRIMARY KEY,
    rule_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    work_item_id TEXT NOT NULL DEFAULT '',
    template_id TEXT NOT NULL DEFAULT '',
    intent TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    idempotency_key TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL,
    blocked_scope TEXT NOT NULL DEFAULT '',
    error_code TEXT NOT NULL DEFAULT '',
    error_message TEXT NOT NULL DEFAULT '',
    scheduled_for TEXT NOT NULL,
    queued_at TEXT NOT NULL,
    not_before TEXT NOT NULL,
    lease_owner TEXT NOT NULL DEFAULT '',
    lease_expires_at TEXT,
    attempt_count INTEGER NOT NULL DEFAULT 0,
    run_id TEXT NOT NULL DEFAULT '',
    work_session_id TEXT NOT NULL DEFAULT '',
    config_snapshot_id TEXT NOT NULL DEFAULT '',
    operation_id TEXT NOT NULL DEFAULT '',
    metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    revision INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS ix_rv3_trigger_dispatches_project
ON runtime_v3_trigger_dispatches(project_id, status, queued_at, dispatch_id);
CREATE UNIQUE INDEX IF NOT EXISTS ux_rv3_trigger_dispatch_idempotency
ON runtime_v3_trigger_dispatches(rule_id, idempotency_key)
WHERE idempotency_key <> '';

CREATE TABLE IF NOT EXISTS runtime_v3_trigger_audit (
    event_id TEXT PRIMARY KEY,
    rule_id TEXT NOT NULL DEFAULT '',
    dispatch_id TEXT NOT NULL DEFAULT '',
    project_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    actor_id TEXT NOT NULL DEFAULT 'operator',
    summary TEXT NOT NULL DEFAULT '',
    metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_rv3_trigger_audit_project
ON runtime_v3_trigger_audit(project_id, created_at DESC);
CREATE INDEX IF NOT EXISTS ix_rv3_trigger_audit_dispatch
ON runtime_v3_trigger_audit(dispatch_id, created_at DESC);

CREATE TABLE IF NOT EXISTS runtime_v3_target_locks (
    project_id TEXT NOT NULL,
    target_key TEXT NOT NULL,
    owner_dispatch_id TEXT NOT NULL,
    owner_run_id TEXT NOT NULL DEFAULT '',
    acquired_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    PRIMARY KEY (project_id, target_key)
);
CREATE INDEX IF NOT EXISTS ix_rv3_target_locks_dispatch
ON runtime_v3_target_locks(owner_dispatch_id);
"""


class TriggerStoreMixin:
    """Persistence methods mixed into RuntimeV3ProductStore."""

    def insert_trigger_rule(self, record: TriggerRuleRecord) -> TriggerRuleRecord:
        definition = record.definition
        with self._lock, self._connection() as connection:
            connection.execute(
                """
                INSERT INTO runtime_v3_trigger_rules
                    (rule_id, project_id, work_item_id, template_id,
                     condition_kind, interval_seconds, event_type,
                     cooldown_seconds, max_runs_per_day, max_total_runs,
                     budget_tokens, requires_confirmation, stop_condition,
                     enabled, metadata_json, next_run_at, last_enqueued_at,
                     last_event_at, run_count_total, run_count_day, run_day_key,
                     created_at, updated_at, archived_at, revision)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    definition.rule_id,
                    definition.project_id,
                    definition.work_item_id,
                    definition.template_id,
                    definition.condition_kind.value,
                    definition.interval_seconds,
                    definition.event_type,
                    definition.cooldown_seconds,
                    definition.max_runs_per_day,
                    definition.max_total_runs,
                    definition.budget_tokens,
                    int(definition.requires_confirmation),
                    definition.stop_condition,
                    int(definition.enabled),
                    canonical_json(definition.metadata),
                    _dt(record.next_run_at),
                    _dt(record.last_enqueued_at),
                    _dt(record.last_event_at),
                    record.run_count_total,
                    record.run_count_day,
                    record.run_day_key,
                    record.created_at.isoformat(),
                    record.updated_at.isoformat(),
                    _dt(record.archived_at),
                    record.revision,
                ),
            )
        return record

    def update_trigger_rule(
        self,
        record: TriggerRuleRecord,
        *,
        expected_revision: int,
    ) -> TriggerRuleRecord:
        definition = record.definition
        with self._lock, self._connection() as connection:
            cursor = connection.execute(
                """
                UPDATE runtime_v3_trigger_rules SET
                    work_item_id = ?, template_id = ?, condition_kind = ?,
                    interval_seconds = ?, event_type = ?, cooldown_seconds = ?,
                    max_runs_per_day = ?, max_total_runs = ?, budget_tokens = ?,
                    requires_confirmation = ?, stop_condition = ?, enabled = ?,
                    metadata_json = ?, next_run_at = ?, last_enqueued_at = ?,
                    last_event_at = ?, run_count_total = ?, run_count_day = ?,
                    run_day_key = ?, updated_at = ?, archived_at = ?, revision = ?
                WHERE rule_id = ? AND revision = ?
                """,
                (
                    definition.work_item_id,
                    definition.template_id,
                    definition.condition_kind.value,
                    definition.interval_seconds,
                    definition.event_type,
                    definition.cooldown_seconds,
                    definition.max_runs_per_day,
                    definition.max_total_runs,
                    definition.budget_tokens,
                    int(definition.requires_confirmation),
                    definition.stop_condition,
                    int(definition.enabled),
                    canonical_json(definition.metadata),
                    _dt(record.next_run_at),
                    _dt(record.last_enqueued_at),
                    _dt(record.last_event_at),
                    record.run_count_total,
                    record.run_count_day,
                    record.run_day_key,
                    record.updated_at.isoformat(),
                    _dt(record.archived_at),
                    record.revision,
                    record.rule_id,
                    expected_revision,
                ),
            )
            if cursor.rowcount != 1:
                raise ValueError("trigger rule revision conflict")
        return record

    def get_trigger_rule(self, rule_id: str) -> TriggerRuleRecord:
        with self._connection() as connection:
            row = connection.execute(
                "SELECT * FROM runtime_v3_trigger_rules WHERE rule_id = ?",
                (rule_id,),
            ).fetchone()
        if row is None:
            raise KeyError(f"unknown trigger rule: {rule_id}")
        return self._trigger_rule_from_row(row)

    def list_trigger_rules(
        self,
        project_id: str | None = None,
        *,
        include_archived: bool = False,
    ) -> tuple[TriggerRuleRecord, ...]:
        clauses = ["1 = 1"]
        params: list[Any] = []
        if project_id:
            clauses.append("project_id = ?")
            params.append(project_id)
        if not include_archived:
            clauses.append("archived_at IS NULL")
        with self._connection() as connection:
            rows = connection.execute(
                "SELECT * FROM runtime_v3_trigger_rules WHERE "
                + " AND ".join(clauses)
                + " ORDER BY project_id, updated_at DESC, rule_id",
                tuple(params),
            ).fetchall()
        return tuple(self._trigger_rule_from_row(row) for row in rows)

    def count_trigger_dispatches(
        self,
        rule_id: str,
        *,
        statuses: tuple[str, ...] | None = None,
    ) -> int:
        clause = "rule_id = ?"
        params: list[Any] = [rule_id]
        if statuses:
            clause += " AND status IN (" + ",".join("?" for _ in statuses) + ")"
            params.extend(statuses)
        with self._connection() as connection:
            row = connection.execute(
                f"SELECT COUNT(*) AS total FROM runtime_v3_trigger_dispatches WHERE {clause}",
                tuple(params),
            ).fetchone()
        return int(row["total"] or 0)

    def insert_trigger_dispatch(
        self,
        record: TriggerDispatchRecord,
    ) -> TriggerDispatchRecord:
        with self._lock, self._connection() as connection:
            connection.execute(
                """
                INSERT INTO runtime_v3_trigger_dispatches
                    (dispatch_id, rule_id, project_id, work_item_id, template_id,
                     intent, reason, idempotency_key, status, blocked_scope,
                     error_code, error_message, scheduled_for, queued_at,
                     not_before, lease_owner, lease_expires_at, attempt_count,
                     run_id, work_session_id, config_snapshot_id, operation_id,
                     metadata_json, created_at, updated_at, revision)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.dispatch_id,
                    record.rule_id,
                    record.project_id,
                    record.work_item_id,
                    record.template_id,
                    record.intent.value,
                    record.reason,
                    record.idempotency_key,
                    record.status.value,
                    record.blocked_scope,
                    record.error_code,
                    record.error_message,
                    record.scheduled_for.isoformat(),
                    record.queued_at.isoformat(),
                    record.not_before.isoformat(),
                    record.lease_owner,
                    _dt(record.lease_expires_at),
                    record.attempt_count,
                    record.run_id,
                    record.work_session_id,
                    record.config_snapshot_id,
                    record.operation_id,
                    canonical_json(record.metadata),
                    record.created_at.isoformat(),
                    record.updated_at.isoformat(),
                    record.revision,
                ),
            )
        return record

    def get_trigger_dispatch(self, dispatch_id: str) -> TriggerDispatchRecord:
        with self._connection() as connection:
            row = connection.execute(
                "SELECT * FROM runtime_v3_trigger_dispatches WHERE dispatch_id = ?",
                (dispatch_id,),
            ).fetchone()
        if row is None:
            raise KeyError(f"unknown trigger dispatch: {dispatch_id}")
        return self._dispatch_from_row(row)

    def get_trigger_dispatch_by_idempotency(
        self,
        rule_id: str,
        idempotency_key: str,
    ) -> TriggerDispatchRecord | None:
        if not idempotency_key:
            return None
        with self._connection() as connection:
            row = connection.execute(
                """
                SELECT * FROM runtime_v3_trigger_dispatches
                WHERE rule_id = ? AND idempotency_key = ?
                """,
                (rule_id, idempotency_key),
            ).fetchone()
        return self._dispatch_from_row(row) if row is not None else None

    def list_trigger_dispatches(
        self,
        project_id: str | None = None,
        *,
        rule_id: str = "",
        status: str = "",
        limit: int = 100,
    ) -> tuple[TriggerDispatchRecord, ...]:
        clauses = ["1 = 1"]
        params: list[Any] = []
        if project_id:
            clauses.append("project_id = ?")
            params.append(project_id)
        if rule_id:
            clauses.append("rule_id = ?")
            params.append(rule_id)
        if status:
            clauses.append("status = ?")
            params.append(status)
        params.append(max(1, min(int(limit), 500)))
        with self._connection() as connection:
            rows = connection.execute(
                "SELECT * FROM runtime_v3_trigger_dispatches WHERE "
                + " AND ".join(clauses)
                + " ORDER BY queued_at DESC, dispatch_id DESC LIMIT ?",
                tuple(params),
            ).fetchall()
        return tuple(self._dispatch_from_row(row) for row in rows)

    def list_trigger_run_ids(self, rule_id: str) -> tuple[str, ...]:
        if not rule_id:
            return ()
        with self._connection() as connection:
            rows = connection.execute(
                """
                SELECT run_id FROM runtime_v3_trigger_dispatches
                WHERE rule_id = ? AND run_id <> ''
                ORDER BY queued_at ASC, dispatch_id ASC
                """,
                (rule_id,),
            ).fetchall()
        return tuple(str(row["run_id"]) for row in rows if str(row["run_id"] or ""))

    def trigger_quota_usage(
        self,
        *,
        day_start: datetime,
        exclude_dispatch_id: str = "",
    ) -> dict[str, Any]:
        """Return global trigger usage for the current day and active set."""

        stamp = day_start.isoformat()
        with self._connection() as connection:
            row = connection.execute(
                """
                SELECT
                    SUM(CASE WHEN queued_at >= ? AND run_id <> '' THEN 1 ELSE 0 END)
                        AS dispatches_today,
                    SUM(CASE WHEN status IN ('leased','running') AND dispatch_id <> ?
                             THEN 1 ELSE 0 END) AS active_dispatches
                FROM runtime_v3_trigger_dispatches
                """,
                (stamp, exclude_dispatch_id),
            ).fetchone()
            run_rows = connection.execute(
                """
                SELECT run_id FROM runtime_v3_trigger_dispatches
                WHERE queued_at >= ? AND run_id <> ''
                ORDER BY queued_at ASC, dispatch_id ASC
                """,
                (stamp,),
            ).fetchall()
        return {
            "dispatches_today": int(row["dispatches_today"] or 0)
            if row is not None
            else 0,
            "active_dispatches": int(row["active_dispatches"] or 0)
            if row is not None
            else 0,
            "run_ids_today": tuple(
                str(item["run_id"]) for item in run_rows if item["run_id"]
            ),
        }

    def list_dispatchable_trigger_dispatches(
        self,
        now: datetime,
        *,
        limit: int = 500,
    ) -> tuple[TriggerDispatchRecord, ...]:
        stamp = now.isoformat()
        with self._connection() as connection:
            rows = connection.execute(
                """
                WITH ranked AS (
                    SELECT d.*,
                           ROW_NUMBER() OVER (
                               PARTITION BY d.project_id
                               ORDER BY d.queued_at ASC, d.dispatch_id ASC
                           ) AS fair_rank
                    FROM runtime_v3_trigger_dispatches AS d
                    WHERE d.status IN ('queued','blocked','leased')
                      AND NOT (d.status = 'blocked' AND d.error_code = 'confirmation_required')
                      AND d.not_before <= ?
                      AND (d.lease_owner = '' OR d.lease_expires_at IS NULL OR d.lease_expires_at <= ?)
                )
                SELECT * FROM ranked
                ORDER BY fair_rank ASC, queued_at ASC, project_id ASC, dispatch_id ASC
                LIMIT ?
                """,
                (stamp, stamp, max(1, min(int(limit), 500))),
            ).fetchall()
        return tuple(self._dispatch_from_row(row) for row in rows)

    def claim_trigger_dispatch(
        self,
        dispatch_id: str,
        *,
        owner_id: str,
        lease_expires_at: datetime,
        now: datetime,
    ) -> TriggerDispatchRecord | None:
        with self._lock, self._connection() as connection:
            cursor = connection.execute(
                """
                UPDATE runtime_v3_trigger_dispatches SET
                    status = 'leased', lease_owner = ?, lease_expires_at = ?,
                    attempt_count = attempt_count + 1, revision = revision + 1,
                    updated_at = ?
                WHERE dispatch_id = ?
                  AND status IN ('queued','blocked','leased')
                  AND not_before <= ?
                  AND (lease_owner = '' OR lease_expires_at IS NULL OR lease_expires_at <= ?)
                """,
                (
                    owner_id,
                    lease_expires_at.isoformat(),
                    now.isoformat(),
                    dispatch_id,
                    now.isoformat(),
                    now.isoformat(),
                ),
            )
            if cursor.rowcount != 1:
                return None
            row = connection.execute(
                "SELECT * FROM runtime_v3_trigger_dispatches WHERE dispatch_id = ?",
                (dispatch_id,),
            ).fetchone()
        return self._dispatch_from_row(row) if row is not None else None

    def update_trigger_dispatch(
        self,
        record: TriggerDispatchRecord,
        *,
        expected_revision: int,
    ) -> TriggerDispatchRecord:
        with self._lock, self._connection() as connection:
            cursor = connection.execute(
                """
                UPDATE runtime_v3_trigger_dispatches SET
                    work_item_id = ?, template_id = ?, intent = ?, reason = ?,
                    status = ?, blocked_scope = ?, error_code = ?,
                    error_message = ?, scheduled_for = ?, not_before = ?,
                    lease_owner = ?, lease_expires_at = ?, run_id = ?,
                    work_session_id = ?, config_snapshot_id = ?, operation_id = ?,
                    metadata_json = ?, updated_at = ?, revision = ?
                WHERE dispatch_id = ? AND revision = ?
                """,
                (
                    record.work_item_id,
                    record.template_id,
                    record.intent.value,
                    record.reason,
                    record.status.value,
                    record.blocked_scope,
                    record.error_code,
                    record.error_message,
                    record.scheduled_for.isoformat(),
                    record.not_before.isoformat(),
                    record.lease_owner,
                    _dt(record.lease_expires_at),
                    record.run_id,
                    record.work_session_id,
                    record.config_snapshot_id,
                    record.operation_id,
                    canonical_json(record.metadata),
                    record.updated_at.isoformat(),
                    record.revision,
                    record.dispatch_id,
                    expected_revision,
                ),
            )
            if cursor.rowcount != 1:
                raise ValueError("trigger dispatch revision conflict")
        return record

    def insert_trigger_audit(self, event: TriggerAuditEvent) -> TriggerAuditEvent:
        with self._lock, self._connection() as connection:
            connection.execute(
                """
                INSERT INTO runtime_v3_trigger_audit
                    (event_id, rule_id, dispatch_id, project_id, event_type,
                     actor_id, summary, metadata_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event.event_id,
                    event.rule_id,
                    event.dispatch_id,
                    event.project_id,
                    event.event_type,
                    event.actor_id,
                    event.summary,
                    canonical_json(event.metadata),
                    event.created_at.isoformat(),
                ),
            )
        return event

    def list_trigger_audit(
        self,
        *,
        project_id: str | None = None,
        rule_id: str = "",
        dispatch_id: str = "",
        limit: int = 50,
    ) -> tuple[TriggerAuditEvent, ...]:
        clauses = ["1 = 1"]
        params: list[Any] = []
        if project_id:
            clauses.append("project_id = ?")
            params.append(project_id)
        if rule_id:
            clauses.append("rule_id = ?")
            params.append(rule_id)
        if dispatch_id:
            clauses.append("dispatch_id = ?")
            params.append(dispatch_id)
        params.append(max(1, min(int(limit), 500)))
        with self._connection() as connection:
            rows = connection.execute(
                "SELECT * FROM runtime_v3_trigger_audit WHERE "
                + " AND ".join(clauses)
                + " ORDER BY created_at DESC, event_id DESC LIMIT ?",
                tuple(params),
            ).fetchall()
        return tuple(self._audit_from_row(row) for row in rows)

    def acquire_target_locks(
        self,
        *,
        project_id: str,
        dispatch_id: str,
        run_id: str,
        target_keys: tuple[str, ...],
        now: datetime,
        expires_at: datetime,
    ) -> bool:
        keys = tuple(sorted({str(item).strip() for item in target_keys if str(item).strip()}))
        if not keys:
            return True
        with self._lock, self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                placeholders = ",".join("?" for _ in keys)
                conflicts = connection.execute(
                    f"""
                    SELECT target_key FROM runtime_v3_target_locks
                    WHERE project_id = ? AND target_key IN ({placeholders})
                      AND owner_dispatch_id <> ? AND expires_at > ?
                    """,
                    (project_id, *keys, dispatch_id, now.isoformat()),
                ).fetchall()
                if conflicts:
                    connection.rollback()
                    return False
                for key in keys:
                    connection.execute(
                        """
                        INSERT INTO runtime_v3_target_locks
                            (project_id, target_key, owner_dispatch_id, owner_run_id,
                             acquired_at, expires_at, metadata_json)
                        VALUES (?, ?, ?, ?, ?, ?, '{}')
                        ON CONFLICT(project_id, target_key) DO UPDATE SET
                            owner_dispatch_id = excluded.owner_dispatch_id,
                            owner_run_id = excluded.owner_run_id,
                            acquired_at = excluded.acquired_at,
                            expires_at = excluded.expires_at
                        """,
                        (
                            project_id,
                            key,
                            dispatch_id,
                            run_id,
                            now.isoformat(),
                            expires_at.isoformat(),
                        ),
                    )
                connection.commit()
                return True
            except Exception:
                connection.rollback()
                raise

    def release_target_locks(
        self,
        *,
        dispatch_id: str = "",
        run_id: str = "",
    ) -> None:
        if not dispatch_id and not run_id:
            return
        clauses: list[str] = []
        params: list[Any] = []
        if dispatch_id:
            clauses.append("owner_dispatch_id = ?")
            params.append(dispatch_id)
        if run_id:
            clauses.append("owner_run_id = ?")
            params.append(run_id)
        with self._lock, self._connection() as connection:
            connection.execute(
                "DELETE FROM runtime_v3_target_locks WHERE " + " OR ".join(clauses),
                tuple(params),
            )

    def release_expired_target_locks(
        self,
        now: datetime,
        *,
        project_id: str = "",
    ) -> int:
        with self._lock, self._connection() as connection:
            if project_id:
                cursor = connection.execute(
                    """
                    DELETE FROM runtime_v3_target_locks
                    WHERE project_id = ? AND expires_at <= ?
                    """,
                    (project_id, now.isoformat()),
                )
            else:
                cursor = connection.execute(
                    "DELETE FROM runtime_v3_target_locks WHERE expires_at <= ?",
                    (now.isoformat(),),
                )
        return int(cursor.rowcount or 0)

    @staticmethod
    def _trigger_rule_from_row(row: Any) -> TriggerRuleRecord:
        definition = TriggerRuleDefinition(
            rule_id=str(row["rule_id"]),
            project_id=str(row["project_id"]),
            work_item_id=str(row["work_item_id"] or ""),
            template_id=str(row["template_id"] or ""),
            condition_kind=TriggerConditionKind(str(row["condition_kind"])),
            interval_seconds=row["interval_seconds"],
            event_type=str(row["event_type"] or ""),
            cooldown_seconds=int(row["cooldown_seconds"]),
            max_runs_per_day=int(row["max_runs_per_day"]),
            max_total_runs=int(row["max_total_runs"]),
            budget_tokens=int(row["budget_tokens"]),
            requires_confirmation=bool(row["requires_confirmation"]),
            stop_condition=str(row["stop_condition"] or ""),
            enabled=bool(row["enabled"]),
            metadata=json_load(str(row["metadata_json"] or "{}"), {}),
        )
        return TriggerRuleRecord(
            definition=definition,
            next_run_at=_parse_optional(row["next_run_at"]),
            last_enqueued_at=_parse_optional(row["last_enqueued_at"]),
            last_event_at=_parse_optional(row["last_event_at"]),
            run_count_total=int(row["run_count_total"]),
            run_count_day=int(row["run_count_day"]),
            run_day_key=str(row["run_day_key"] or ""),
            created_at=parse_dt(str(row["created_at"])),
            updated_at=parse_dt(str(row["updated_at"])),
            archived_at=_parse_optional(row["archived_at"]),
            revision=int(row["revision"]),
        )

    @staticmethod
    def _dispatch_from_row(row: Any) -> TriggerDispatchRecord:
        return TriggerDispatchRecord(
            dispatch_id=str(row["dispatch_id"]),
            rule_id=str(row["rule_id"]),
            project_id=str(row["project_id"]),
            work_item_id=str(row["work_item_id"] or ""),
            template_id=str(row["template_id"] or ""),
            intent=TriggerConditionKind(str(row["intent"])),
            reason=str(row["reason"] or ""),
            idempotency_key=str(row["idempotency_key"] or ""),
            status=TriggerDispatchStatus(str(row["status"])),
            blocked_scope=str(row["blocked_scope"] or ""),
            error_code=str(row["error_code"] or ""),
            error_message=str(row["error_message"] or ""),
            scheduled_for=parse_dt(str(row["scheduled_for"])),
            queued_at=parse_dt(str(row["queued_at"])),
            not_before=parse_dt(str(row["not_before"])),
            lease_owner=str(row["lease_owner"] or ""),
            lease_expires_at=_parse_optional(row["lease_expires_at"]),
            attempt_count=int(row["attempt_count"]),
            run_id=str(row["run_id"] or ""),
            work_session_id=str(row["work_session_id"] or ""),
            config_snapshot_id=str(row["config_snapshot_id"] or ""),
            operation_id=str(row["operation_id"] or ""),
            metadata=json_load(str(row["metadata_json"] or "{}"), {}),
            created_at=parse_dt(str(row["created_at"])),
            updated_at=parse_dt(str(row["updated_at"])),
            revision=int(row["revision"]),
        )

    @staticmethod
    def _audit_from_row(row: Any) -> TriggerAuditEvent:
        return TriggerAuditEvent(
            event_id=str(row["event_id"]),
            rule_id=str(row["rule_id"] or ""),
            dispatch_id=str(row["dispatch_id"] or ""),
            project_id=str(row["project_id"]),
            event_type=str(row["event_type"]),
            actor_id=str(row["actor_id"] or "operator"),
            summary=str(row["summary"] or ""),
            metadata=json_load(str(row["metadata_json"] or "{}"), {}),
            created_at=parse_dt(str(row["created_at"])),
        )


def _dt(value: datetime | None) -> str | None:
    return value.isoformat() if value is not None else None


def _parse_optional(value: Any) -> datetime | None:
    return parse_dt(str(value)) if value else None
