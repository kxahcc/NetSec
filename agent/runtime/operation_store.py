from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

from agent.runtime.event_store import EventStoreError, LeaseConflict
from agent.runtime.operation_contracts import (
    TERMINAL_OPERATION_STATUSES,
    OperationLease,
    SustainedOperationSnapshot,
    SustainedOperationSpec,
    SustainedOperationState,
)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _json(value: object) -> str:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )


class RuntimeV3OperationStore:
    """Small durable coordinator store. Run events remain the only truth."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        with self._connection() as connection:
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS runtime_v3_operations (
                    operation_id TEXT PRIMARY KEY,
                    spec_json TEXT NOT NULL,
                    state_json TEXT NOT NULL,
                    version INTEGER NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS runtime_v3_operation_leases (
                    operation_id TEXT PRIMARY KEY,
                    owner_id TEXT NOT NULL,
                    revision INTEGER NOT NULL,
                    expires_at TEXT NOT NULL,
                    FOREIGN KEY (operation_id)
                        REFERENCES runtime_v3_operations(operation_id)
                );
                """
            )

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=30, isolation_level=None)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("PRAGMA foreign_keys=ON")
        return connection

    @contextmanager
    def _connection(self):
        connection = self._connect()
        try:
            yield connection
        finally:
            connection.close()

    @staticmethod
    def _snapshot(row: sqlite3.Row) -> SustainedOperationSnapshot:
        return SustainedOperationSnapshot(
            spec=SustainedOperationSpec.model_validate_json(row["spec_json"]),
            state=SustainedOperationState.model_validate_json(row["state_json"]),
            version=int(row["version"]),
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

    def create(self, spec: SustainedOperationSpec) -> SustainedOperationSnapshot:
        spec_json = _json(spec.model_dump(mode="json"))
        state_json = _json(SustainedOperationState().model_dump(mode="json"))
        now = _now().isoformat()
        with self._lock, self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                row = connection.execute(
                    "SELECT * FROM runtime_v3_operations WHERE operation_id = ?",
                    (spec.operation_id,),
                ).fetchone()
                if row is not None:
                    if row["spec_json"] != spec_json:
                        raise EventStoreError("operation identity conflict")
                    connection.commit()
                    return self._snapshot(row)
                connection.execute(
                    """
                    INSERT INTO runtime_v3_operations
                        (operation_id, spec_json, state_json, version,
                         created_at, updated_at)
                    VALUES (?, ?, ?, 1, ?, ?)
                    """,
                    (spec.operation_id, spec_json, state_json, now, now),
                )
                row = connection.execute(
                    "SELECT * FROM runtime_v3_operations WHERE operation_id = ?",
                    (spec.operation_id,),
                ).fetchone()
                connection.commit()
                return self._snapshot(row)
            except Exception:
                connection.rollback()
                raise

    def snapshot(self, operation_id: str) -> SustainedOperationSnapshot:
        with self._connection() as connection:
            row = connection.execute(
                "SELECT * FROM runtime_v3_operations WHERE operation_id = ?",
                (operation_id,),
            ).fetchone()
        if row is None:
            raise EventStoreError(f"unknown sustained operation: {operation_id}")
        return self._snapshot(row)

    def list_operations(
        self,
        *,
        include_terminal: bool = False,
        limit: int = 500,
    ) -> tuple[SustainedOperationSnapshot, ...]:
        with self._connection() as connection:
            rows = connection.execute(
                "SELECT * FROM runtime_v3_operations ORDER BY updated_at DESC LIMIT ?",
                (max(1, min(limit, 2000)),),
            ).fetchall()
        snapshots = (self._snapshot(row) for row in rows)
        if include_terminal:
            return tuple(snapshots)
        return tuple(
            item
            for item in snapshots
            if item.state.status not in TERMINAL_OPERATION_STATUSES
        )

    def find_operation_for_run(
        self,
        run_id: str,
    ) -> SustainedOperationSnapshot | None:
        for snapshot in self.list_operations(limit=2000):
            if snapshot.state.find_run(run_id) is not None:
                return snapshot
        return None

    def acquire_lease(
        self,
        operation_id: str,
        owner_id: str,
        *,
        ttl_seconds: int = 120,
        now: datetime | None = None,
    ) -> OperationLease:
        current_time = now or _now()
        expires_at = current_time + timedelta(seconds=max(1, ttl_seconds))
        with self._lock, self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                exists = connection.execute(
                    "SELECT 1 FROM runtime_v3_operations WHERE operation_id = ?",
                    (operation_id,),
                ).fetchone()
                if exists is None:
                    raise EventStoreError(f"unknown sustained operation: {operation_id}")
                current = connection.execute(
                    """
                    SELECT * FROM runtime_v3_operation_leases
                    WHERE operation_id = ?
                    """,
                    (operation_id,),
                ).fetchone()
                if (
                    current is not None
                    and current["owner_id"]
                    and current["owner_id"] != owner_id
                    and datetime.fromisoformat(current["expires_at"]) > current_time
                ):
                    raise LeaseConflict("operation is leased by another coordinator")
                if current is None:
                    revision = 1
                elif current["owner_id"] == owner_id:
                    revision = int(current["revision"])
                else:
                    revision = int(current["revision"]) + 1
                connection.execute(
                    """
                    INSERT INTO runtime_v3_operation_leases
                        (operation_id, owner_id, revision, expires_at)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(operation_id) DO UPDATE SET
                        owner_id = excluded.owner_id,
                        revision = excluded.revision,
                        expires_at = excluded.expires_at
                    """,
                    (operation_id, owner_id, revision, expires_at.isoformat()),
                )
                connection.commit()
            except Exception:
                connection.rollback()
                raise
        return OperationLease(
            operation_id=operation_id,
            owner_id=owner_id,
            revision=revision,
            expires_at=expires_at,
        )

    def release_lease(self, lease: OperationLease) -> None:
        with self._lock, self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                connection.execute(
                    """
                    UPDATE runtime_v3_operation_leases
                    SET owner_id = '', expires_at = ?
                    WHERE operation_id = ? AND owner_id = ? AND revision = ?
                    """,
                    (
                        _now().isoformat(),
                        lease.operation_id,
                        lease.owner_id,
                        lease.revision,
                    ),
                )
                connection.commit()
            except Exception:
                connection.rollback()
                raise

    def mutate(
        self,
        operation_id: str,
        *,
        expected_version: int,
        lease: OperationLease,
        state: SustainedOperationState,
        spec: SustainedOperationSpec | None = None,
        now: datetime | None = None,
    ) -> SustainedOperationSnapshot:
        current_time = now or _now()
        with self._lock, self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                current_lease = connection.execute(
                    """
                    SELECT * FROM runtime_v3_operation_leases
                    WHERE operation_id = ?
                    """,
                    (operation_id,),
                ).fetchone()
                if (
                    current_lease is None
                    or current_lease["owner_id"] != lease.owner_id
                    or int(current_lease["revision"]) != lease.revision
                ):
                    raise LeaseConflict("operation lease fencing failed")
                row = connection.execute(
                    "SELECT * FROM runtime_v3_operations WHERE operation_id = ?",
                    (operation_id,),
                ).fetchone()
                if row is None:
                    raise EventStoreError(f"unknown sustained operation: {operation_id}")
                if int(row["version"]) != expected_version:
                    raise LeaseConflict("operation version compare-and-swap failed")
                spec_json = (
                    _json(spec.model_dump(mode="json"))
                    if spec is not None
                    else row["spec_json"]
                )
                connection.execute(
                    """
                    UPDATE runtime_v3_operations
                    SET spec_json = ?, state_json = ?, version = version + 1,
                        updated_at = ?
                    WHERE operation_id = ?
                    """,
                    (
                        spec_json,
                        _json(state.model_dump(mode="json")),
                        current_time.isoformat(),
                        operation_id,
                    ),
                )
                updated = connection.execute(
                    "SELECT * FROM runtime_v3_operations WHERE operation_id = ?",
                    (operation_id,),
                ).fetchone()
                connection.commit()
                return self._snapshot(updated)
            except Exception:
                connection.rollback()
                raise
