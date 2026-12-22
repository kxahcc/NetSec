from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Mapping, Sequence

from netsec_runtime_v3_contracts import (
    RunCheckpoint,
    RunEvent,
    RunEventType,
    RunLease,
    RunStatus,
    TaskSpec,
    TerminationReason,
)

from agent.verification.persisted_redaction import redact_persisted_value


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class EventStoreError(RuntimeError):
    pass


class IdempotencyConflict(EventStoreError):
    pass


class CheckpointConflict(EventStoreError):
    pass


class RunIdentityConflict(EventStoreError):
    pass


class TerminalStateConflict(EventStoreError):
    pass


class LeaseConflict(EventStoreError):
    pass


def _canonical_json(value: object) -> str:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _event_fingerprint(row: Mapping[str, object]) -> str:
    return _sha256(
        _canonical_json(
            {
                "event_id": row["event_id"],
                "run_id": row["run_id"],
                "sequence": row["sequence"],
                "event_type": row["event_type"],
                "schema_version": row["schema_version"],
                "occurred_at": row["occurred_at"],
                "actor": row["actor"],
                "correlation_id": row["correlation_id"],
                "idempotency_key": row["idempotency_key"],
                "action_id": row["action_id"],
                "observation_id": row["observation_id"],
                "evidence_id": row["evidence_id"],
                "payload_sha256": row["payload_sha256"],
                "prev_event_sha256": row["prev_event_sha256"],
            }
        )
    )


def _verify_event_rows(
    rows: Sequence[sqlite3.Row],
    *,
    expected_first_sequence: int = 1,
    expected_previous_hash: str = "",
) -> None:
    previous_hash = expected_previous_hash
    expected_sequence = max(1, int(expected_first_sequence))
    for row in rows:
        row_sequence = int(row["sequence"])
        if row_sequence != expected_sequence:
            raise EventStoreError(
                f"event sequence mismatch: expected {expected_sequence}, got {row_sequence}"
            )
        payload_sha256 = _sha256(str(row["payload_json"]))
        if payload_sha256 != str(row["payload_sha256"]):
            raise EventStoreError(
                f"event payload hash mismatch at sequence {row['sequence']}"
            )
        expected_event_id = _sha256(
            f"{row['run_id']}|{row['sequence']}|{row['event_type']}|{payload_sha256}"
        )[:32]
        if expected_event_id != str(row["event_id"]):
            raise EventStoreError(
                f"event id mismatch at sequence {row['sequence']}"
            )
        if str(row["prev_event_sha256"]) != previous_hash:
            raise EventStoreError(
                f"event chain mismatch at sequence {row['sequence']}"
            )
        previous_hash = _event_fingerprint(row)
        expected_sequence += 1


class RuntimeV3SQLiteStore:
    """Durable Runtime V3 event and checkpoint store."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(
            self.path,
            timeout=30,
            isolation_level=None,
        )
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys=ON")
        return connection

    @contextmanager
    def _connection(self):
        connection = self._connect()
        try:
            yield connection
        finally:
            connection.close()

    def _initialize(self) -> None:
        with self._lock, self._connection() as connection:
            connection.execute("PRAGMA journal_mode=WAL")
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS runtime_v3_runs (
                    run_id TEXT PRIMARY KEY,
                    task_json TEXT NOT NULL,
                    status TEXT NOT NULL,
                    terminal_reason TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS runtime_v3_events (
                    run_id TEXT NOT NULL,
                    sequence INTEGER NOT NULL,
                    event_id TEXT NOT NULL UNIQUE,
                    event_type TEXT NOT NULL,
                    schema_version TEXT NOT NULL DEFAULT 'netsec.runtime_v3_event/1',
                    occurred_at TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    correlation_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL DEFAULT '',
                    action_id TEXT NOT NULL DEFAULT '',
                    observation_id TEXT NOT NULL DEFAULT '',
                    evidence_id TEXT NOT NULL DEFAULT '',
                    payload_json TEXT NOT NULL,
                    payload_sha256 TEXT NOT NULL,
                    prev_event_sha256 TEXT NOT NULL,
                    PRIMARY KEY (run_id, sequence),
                    FOREIGN KEY (run_id) REFERENCES runtime_v3_runs(run_id)
                );
                CREATE UNIQUE INDEX IF NOT EXISTS
                    ix_runtime_v3_event_idempotency
                ON runtime_v3_events(run_id, idempotency_key)
                WHERE idempotency_key <> '';
                CREATE TABLE IF NOT EXISTS runtime_v3_checkpoints (
                    run_id TEXT PRIMARY KEY,
                    event_sequence INTEGER NOT NULL,
                    checkpoint_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    FOREIGN KEY (run_id) REFERENCES runtime_v3_runs(run_id)
                );
                CREATE TABLE IF NOT EXISTS runtime_v3_run_leases (
                    run_id TEXT PRIMARY KEY,
                    owner_id TEXT NOT NULL,
                    revision INTEGER NOT NULL,
                    expires_at TEXT NOT NULL,
                    FOREIGN KEY (run_id) REFERENCES runtime_v3_runs(run_id)
                );
                CREATE INDEX IF NOT EXISTS ix_runtime_v3_runs_status_updated
                ON runtime_v3_runs(status, updated_at);
                """
            )
            columns = {
                row["name"]
                for row in connection.execute(
                    "PRAGMA table_info(runtime_v3_events)"
                ).fetchall()
            }
            for name in ("action_id", "observation_id", "evidence_id"):
                if name not in columns:
                    connection.execute(
                        f"ALTER TABLE runtime_v3_events "
                        f"ADD COLUMN {name} TEXT NOT NULL DEFAULT ''"
                    )
            if "schema_version" not in columns:
                connection.execute(
                    "ALTER TABLE runtime_v3_events ADD COLUMN schema_version "
                    "TEXT NOT NULL DEFAULT 'netsec.runtime_v3_event/1'"
                )

    @staticmethod
    def _event_from_row(row: sqlite3.Row) -> RunEvent:
        return RunEvent(
            event_id=row["event_id"],
            run_id=row["run_id"],
            sequence=int(row["sequence"]),
            event_type=RunEventType(row["event_type"]),
            schema_version=row["schema_version"],
            occurred_at=row["occurred_at"],
            actor=row["actor"],
            correlation_id=row["correlation_id"],
            idempotency_key=row["idempotency_key"],
            action_id=row["action_id"],
            observation_id=row["observation_id"],
            evidence_id=row["evidence_id"],
            payload=json.loads(row["payload_json"]),
            payload_sha256=row["payload_sha256"],
            prev_event_sha256=row["prev_event_sha256"],
        )

    def create_run(self, run_id: str, task: TaskSpec) -> None:
        now = _utc_now().isoformat()
        task_json = _canonical_json(task.model_dump(mode="json"))
        with self._lock, self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                existing = connection.execute(
                    "SELECT task_json FROM runtime_v3_runs WHERE run_id = ?",
                    (run_id,),
                ).fetchone()
                if existing is not None and existing["task_json"] != task_json:
                    raise RunIdentityConflict(
                        f"run {run_id} is already bound to a different TaskSpec"
                    )
                if existing is None:
                    connection.execute(
                        """
                        INSERT INTO runtime_v3_runs
                            (run_id, task_json, status, created_at, updated_at)
                        VALUES (?, ?, ?, ?, ?)
                        """,
                        (run_id, task_json, RunStatus.PLANNED, now, now),
                    )
                event_count = int(
                    connection.execute(
                        "SELECT COUNT(*) AS count FROM runtime_v3_events WHERE run_id = ?",
                        (run_id,),
                    ).fetchone()["count"]
                )
                if event_count == 0:
                    payload = {
                        "task": redact_persisted_value(task.model_dump(mode="json"))
                    }
                    payload_json = _canonical_json(payload)
                    payload_sha256 = _sha256(payload_json)
                    event_id = _sha256(
                        f"{run_id}|1|{RunEventType.RUN_CREATED.value}|{payload_sha256}"
                    )[:32]
                    connection.execute(
                        """
                        INSERT INTO runtime_v3_events
                            (run_id, sequence, event_id, event_type, schema_version,
                             occurred_at,
                             actor, correlation_id, idempotency_key, action_id,
                             observation_id, evidence_id, payload_json,
                             payload_sha256, prev_event_sha256)
                        VALUES (?, 1, ?, ?, 'netsec.runtime_v3_event/1', ?,
                                'platform', ?, 'run-created',
                                '', '', '', ?, ?, '')
                        """,
                        (
                            run_id,
                            event_id,
                            RunEventType.RUN_CREATED.value,
                            now,
                            run_id,
                            payload_json,
                            payload_sha256,
                        ),
                    )
                connection.commit()
            except Exception:
                connection.rollback()
                raise

    def extend_run_max_steps(self, run_id: str, max_steps: int) -> TaskSpec:
        """Explicitly extend a terminal run's step budget before a resume.

        A run's task identity is immutable. The sole authorized revision is the
        operator-selected execution bound, recorded again in the RESUMED event.
        """

        requested = int(max_steps)
        with self._lock, self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                row = connection.execute(
                    "SELECT task_json, terminal_reason FROM runtime_v3_runs WHERE run_id = ?",
                    (run_id,),
                ).fetchone()
                if row is None:
                    raise EventStoreError(f"unknown run: {run_id}")
                reason = str(row["terminal_reason"] or "")
                if reason not in {
                    TerminationReason.PROVIDER_FAILED.value,
                    TerminationReason.MODEL_PROTOCOL_FAILED.value,
                    TerminationReason.BUDGET_EXHAUSTED.value,
                }:
                    raise TerminalStateConflict(
                        f"run {run_id} is not eligible for a budget extension"
                    )
                task = TaskSpec.model_validate_json(row["task_json"])
                current = int(task.metadata.get("max_steps") or 0)
                if requested <= current:
                    raise ValueError(
                        f"max_steps must increase beyond the current bound {current}"
                    )
                updated = task.model_copy(
                    update={
                        "metadata": {
                            **task.metadata,
                            "max_steps": requested,
                            "max_steps_revised_from": current,
                        }
                    }
                )
                connection.execute(
                    "UPDATE runtime_v3_runs SET task_json = ?, updated_at = ? WHERE run_id = ?",
                    (
                        _canonical_json(updated.model_dump(mode="json")),
                        _utc_now().isoformat(),
                        run_id,
                    ),
                )
                connection.commit()
                return updated
            except Exception:
                connection.rollback()
                raise

    def _existing_idempotent_event(
        self,
        connection: sqlite3.Connection,
        run_id: str,
        idempotency_key: str,
        payload_sha256: str,
    ) -> RunEvent | None:
        if not idempotency_key:
            return None
        row = connection.execute(
            """
            SELECT * FROM runtime_v3_events
            WHERE run_id = ? AND idempotency_key = ?
            """,
            (run_id, idempotency_key),
        ).fetchone()
        if row is None:
            return None
        _verify_event_rows(
            (row,),
            expected_first_sequence=int(row["sequence"]),
            expected_previous_hash=str(row["prev_event_sha256"]),
        )
        if row["payload_sha256"] != payload_sha256:
            raise IdempotencyConflict(
                f"idempotency key reused with different payload: {idempotency_key}"
            )
        return self._event_from_row(row)

    def append_event(
        self,
        run_id: str,
        event_type: RunEventType,
        payload: Mapping[str, object],
        *,
        actor: str = "platform",
        correlation_id: str = "",
        idempotency_key: str = "",
        action_id: str = "",
        observation_id: str = "",
        evidence_id: str = "",
        checkpoint: RunCheckpoint | None = None,
        lease: RunLease | None = None,
    ) -> RunEvent:
        payload_json = _canonical_json(dict(payload))
        payload_sha256 = _sha256(payload_json)
        with self._lock, self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                if lease is not None:
                    current_lease = connection.execute(
                        "SELECT * FROM runtime_v3_run_leases WHERE run_id = ?",
                        (run_id,),
                    ).fetchone()
                    # Lease expiry gates when a different worker may take over.
                    # Once a worker is superseded its owner_id changes and stale
                    # appends fail. The current owner may continue after a sleep
                    # or clock jump until that takeover actually happens.
                    if (
                        current_lease is None
                        or current_lease["owner_id"] != lease.owner_id
                        or int(current_lease["revision"]) != lease.revision
                    ):
                        raise LeaseConflict("event append requires current run lease")
                existing = self._existing_idempotent_event(
                    connection,
                    run_id,
                    idempotency_key,
                    payload_sha256,
                )
                if existing is not None:
                    connection.commit()
                    return existing
                sequence_state = connection.execute(
                    """
                    SELECT MIN(sequence) AS min_sequence,
                           MAX(sequence) AS max_sequence,
                           COUNT(*) AS event_count
                    FROM runtime_v3_events
                    WHERE run_id = ?
                    """,
                    (run_id,),
                ).fetchone()
                event_count = int(sequence_state["event_count"] or 0)
                if event_count:
                    min_sequence = int(sequence_state["min_sequence"] or 0)
                    max_sequence = int(sequence_state["max_sequence"] or 0)
                    if (
                        min_sequence != 1
                        or event_count != max_sequence - min_sequence + 1
                    ):
                        raise EventStoreError(
                            f"event sequence is not contiguous for run {run_id}"
                        )
                last_state_event = connection.execute(
                    """
                    SELECT event_type FROM runtime_v3_events
                    WHERE run_id = ? AND event_type IN (?, ?, ?)
                    ORDER BY sequence DESC LIMIT 1
                    """,
                    (
                        run_id,
                        RunEventType.RUN_FINISHED.value,
                        RunEventType.RUN_CANCELLED.value,
                        RunEventType.RUN_RESUMED.value,
                    ),
                ).fetchone()
                if last_state_event is not None and last_state_event["event_type"] in {
                    RunEventType.RUN_FINISHED.value,
                    RunEventType.RUN_CANCELLED.value,
                }:
                    previous_reason = str(
                        payload.get("previous_terminal_reason") or ""
                    )
                    current_run = connection.execute(
                        """
                        SELECT terminal_reason, task_json
                        FROM runtime_v3_runs WHERE run_id = ?
                        """,
                        (run_id,),
                    ).fetchone()
                    if (
                        event_type != RunEventType.RUN_RESUMED
                        or actor != "operator"
                        or previous_reason
                        not in {
                            TerminationReason.PROVIDER_FAILED.value,
                            TerminationReason.MODEL_PROTOCOL_FAILED.value,
                            TerminationReason.PLATFORM_FAILED.value,
                            TerminationReason.BUDGET_EXHAUSTED.value,
                        }
                        or current_run is None
                        or str(current_run["terminal_reason"] or "")
                        != previous_reason
                    ):
                        raise TerminalStateConflict(
                            f"run {run_id} is already terminal: "
                            f"{last_state_event['event_type']}"
                        )
                    if previous_reason == TerminationReason.BUDGET_EXHAUSTED.value:
                        task = TaskSpec.model_validate_json(current_run["task_json"])
                        current_bound = int(task.metadata.get("max_steps") or 0)
                        revised_from = int(
                            task.metadata.get("max_steps_revised_from") or -1
                        )
                        requested_bound = int(payload.get("max_steps") or 0)
                        if (
                            revised_from < 0
                            or requested_bound <= revised_from
                            or requested_bound != current_bound
                        ):
                            raise TerminalStateConflict(
                                "budget-exhausted resume requires an explicit "
                                "task-bound extension"
                            )
                last = connection.execute(
                    """
                    SELECT *
                    FROM runtime_v3_events
                    WHERE run_id = ?
                    ORDER BY sequence DESC LIMIT 1
                    """,
                    (run_id,),
                ).fetchone()
                if last is None:
                    task_row = connection.execute(
                        "SELECT 1 FROM runtime_v3_runs WHERE run_id = ?",
                        (run_id,),
                    ).fetchone()
                    if task_row is None:
                        raise EventStoreError(f"unknown run: {run_id}")
                sequence = int(last["sequence"]) + 1 if last is not None else 1
                prev_event_sha256 = _event_fingerprint(last) if last is not None else ""
                occurred_at = _utc_now().isoformat()
                event_id = _sha256(
                    f"{run_id}|{sequence}|{event_type.value}|{payload_sha256}"
                )[:32]
                connection.execute(
                    """
                    INSERT INTO runtime_v3_events
                        (run_id, sequence, event_id, event_type, schema_version,
                         occurred_at,
                         actor, correlation_id, idempotency_key, action_id,
                         observation_id, evidence_id, payload_json,
                         payload_sha256, prev_event_sha256)
                    VALUES (?, ?, ?, ?, 'netsec.runtime_v3_event/1', ?,
                            ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        run_id,
                        sequence,
                        event_id,
                        event_type.value,
                        occurred_at,
                        actor,
                        correlation_id,
                        idempotency_key,
                        action_id,
                        observation_id,
                        evidence_id,
                        payload_json,
                        payload_sha256,
                        prev_event_sha256,
                    ),
                )
                if checkpoint is not None:
                    saved = checkpoint.model_copy(
                        update={"run_id": run_id, "event_sequence": sequence}
                    )
                    self._write_checkpoint(connection, saved)
                connection.execute(
                    "UPDATE runtime_v3_runs SET updated_at = ? WHERE run_id = ?",
                    (occurred_at, run_id),
                )
                if event_type in {
                    RunEventType.RUN_FINISHED,
                    RunEventType.RUN_CANCELLED,
                }:
                    status = str(
                        payload.get("status")
                        or (
                            RunStatus.CANCELLED.value
                            if event_type == RunEventType.RUN_CANCELLED
                            else RunStatus.FAILED.value
                        )
                    )
                    reason = str(payload.get("reason") or "")
                    connection.execute(
                        """
                        UPDATE runtime_v3_runs
                        SET status = ?, terminal_reason = ?, updated_at = ?
                        WHERE run_id = ?
                        """,
                        (status, reason, occurred_at, run_id),
                    )
                elif event_type == RunEventType.RUN_STARTED:
                    connection.execute(
                        """
                        UPDATE runtime_v3_runs
                        SET status = ?, terminal_reason = '', updated_at = ?
                        WHERE run_id = ?
                        """,
                        (RunStatus.RUNNING.value, occurred_at, run_id),
                    )
                elif event_type == RunEventType.RUN_PAUSED:
                    reason = str(
                        payload.get("reason")
                        or TerminationReason.AWAITING_USER.value
                    )
                    connection.execute(
                        """
                        UPDATE runtime_v3_runs
                        SET status = ?, terminal_reason = ?, updated_at = ?
                        WHERE run_id = ?
                        """,
                        (RunStatus.PAUSED.value, reason, occurred_at, run_id),
                    )
                elif event_type == RunEventType.RUN_RESUMED:
                    connection.execute(
                        """
                        UPDATE runtime_v3_runs
                        SET status = ?, terminal_reason = '', updated_at = ?
                        WHERE run_id = ?
                        """,
                        (RunStatus.RUNNING.value, occurred_at, run_id),
                    )
                connection.commit()
            except Exception:
                connection.rollback()
                raise
        return RunEvent(
            event_id=event_id,
            run_id=run_id,
            sequence=sequence,
            event_type=event_type,
            occurred_at=occurred_at,
            actor=actor,
            correlation_id=correlation_id,
            idempotency_key=idempotency_key,
            action_id=action_id,
            observation_id=observation_id,
            evidence_id=evidence_id,
            payload=dict(payload),
            payload_sha256=payload_sha256,
            prev_event_sha256=prev_event_sha256,
        )

    def acquire_lease(
        self,
        run_id: str,
        owner_id: str,
        *,
        ttl_seconds: int = 300,
    ) -> RunLease:
        if not owner_id.strip():
            raise ValueError("owner_id is required")
        now = _utc_now()
        expires_at = now + timedelta(seconds=max(1, ttl_seconds))
        with self._lock, self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                if connection.execute(
                    "SELECT 1 FROM runtime_v3_runs WHERE run_id = ?",
                    (run_id,),
                ).fetchone() is None:
                    raise EventStoreError(f"unknown run: {run_id}")
                current = connection.execute(
                    "SELECT * FROM runtime_v3_run_leases WHERE run_id = ?",
                    (run_id,),
                ).fetchone()
                if (
                    current is not None
                    and current["owner_id"] != owner_id
                    and datetime.fromisoformat(current["expires_at"]) > now
                ):
                    raise LeaseConflict("run is leased by another worker")
                # revision is the fencing epoch, not a heartbeat counter.
                # Same-owner renewal extends expiry without invalidating the
                # already-issued token; takeover always advances the epoch.
                if current is None:
                    revision = 1
                elif current["owner_id"] == owner_id:
                    revision = int(current["revision"])
                else:
                    revision = int(current["revision"]) + 1
                connection.execute(
                    """
                    INSERT INTO runtime_v3_run_leases
                        (run_id, owner_id, revision, expires_at)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(run_id) DO UPDATE SET
                        owner_id = excluded.owner_id,
                        revision = excluded.revision,
                        expires_at = excluded.expires_at
                    """,
                    (run_id, owner_id, revision, expires_at.isoformat()),
                )
                connection.commit()
            except Exception:
                connection.rollback()
                raise
        return RunLease(
            run_id=run_id,
            owner_id=owner_id,
            revision=revision,
            expires_at=expires_at,
        )

    def release_lease(self, lease: RunLease) -> None:
        with self._lock, self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                connection.execute(
                    """
                    DELETE FROM runtime_v3_run_leases
                    WHERE run_id = ? AND owner_id = ? AND revision = ?
                    """,
                    (lease.run_id, lease.owner_id, lease.revision),
                )
                connection.commit()
            except Exception:
                connection.rollback()
                raise

    def run_lease(self, run_id: str) -> RunLease | None:
        with self._connection() as connection:
            row = connection.execute(
                """
                SELECT owner_id, revision, expires_at
                FROM runtime_v3_run_leases
                WHERE run_id = ?
                """,
                (run_id,),
            ).fetchone()
        if row is None:
            return None
        return RunLease(
            run_id=run_id,
            owner_id=str(row["owner_id"]),
            revision=int(row["revision"]),
            expires_at=row["expires_at"],
        )

    def events(self, run_id: str, *, after: int = 0) -> tuple[RunEvent, ...]:
        cursor = max(0, int(after))
        with self._lock, self._connection() as connection:
            connection.execute("BEGIN")
            try:
                run_exists = connection.execute(
                    "SELECT 1 FROM runtime_v3_runs WHERE run_id = ?",
                    (run_id,),
                ).fetchone()
                if run_exists is None:
                    raise EventStoreError(f"unknown run: {run_id}")
                rows = connection.execute(
                    """
                    SELECT * FROM runtime_v3_events
                    WHERE run_id = ?
                    ORDER BY sequence
                    """,
                    (run_id,),
                ).fetchall()
                connection.commit()
            except Exception:
                connection.rollback()
                raise
        if not rows:
            raise EventStoreError(f"run {run_id} has no durable events")
        if cursor > 0 and not any(int(row["sequence"]) == cursor for row in rows):
            raise EventStoreError(
                f"event cursor is not present for run {run_id}: {cursor}"
            )
        # Verify the durable prefix even for cursor reads. Otherwise corruption
        # before the cursor could be silently trusted as an anchor.
        _verify_event_rows(rows)
        return tuple(
            self._event_from_row(row)
            for row in rows
            if int(row["sequence"]) > cursor
        )

    def latest_sequence(self, run_id: str) -> int:
        with self._connection() as connection:
            row = connection.execute(
                "SELECT COALESCE(MAX(sequence), 0) AS sequence "
                "FROM runtime_v3_events WHERE run_id = ?",
                (run_id,),
            ).fetchone()
        return int(row["sequence"])

    def _write_checkpoint(
        self,
        connection: sqlite3.Connection,
        checkpoint: RunCheckpoint,
    ) -> None:
        encoded = _canonical_json(checkpoint.model_dump(mode="json"))
        connection.execute(
            """
            INSERT INTO runtime_v3_checkpoints
                (run_id, event_sequence, checkpoint_json, updated_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(run_id) DO UPDATE SET
                event_sequence = excluded.event_sequence,
                checkpoint_json = excluded.checkpoint_json,
                updated_at = excluded.updated_at
            """,
            (
                checkpoint.run_id,
                checkpoint.event_sequence,
                encoded,
                checkpoint.updated_at.isoformat(),
            ),
        )

    def save_checkpoint(
        self,
        checkpoint: RunCheckpoint,
        *,
        expected_sequence: int | None = None,
    ) -> None:
        with self._lock, self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                latest = int(
                    connection.execute(
                        "SELECT COALESCE(MAX(sequence), 0) AS sequence "
                        "FROM runtime_v3_events WHERE run_id = ?",
                        (checkpoint.run_id,),
                    ).fetchone()["sequence"]
                )
                if checkpoint.event_sequence > latest:
                    raise CheckpointConflict(
                        "checkpoint cannot reference an uncommitted event sequence"
                    )
                current = connection.execute(
                    "SELECT event_sequence FROM runtime_v3_checkpoints WHERE run_id = ?",
                    (checkpoint.run_id,),
                ).fetchone()
                if (
                    expected_sequence is not None
                    and int(current["event_sequence"] if current else 0)
                    != expected_sequence
                ):
                    raise CheckpointConflict("checkpoint compare-and-swap failed")
                if current and checkpoint.event_sequence < int(current["event_sequence"]):
                    raise CheckpointConflict("checkpoint cannot move backwards")
                self._write_checkpoint(connection, checkpoint)
                connection.commit()
            except Exception:
                connection.rollback()
                raise

    def load_checkpoint(self, run_id: str) -> RunCheckpoint | None:
        with self._connection() as connection:
            row = connection.execute(
                "SELECT checkpoint_json FROM runtime_v3_checkpoints WHERE run_id = ?",
                (run_id,),
            ).fetchone()
        return RunCheckpoint.model_validate_json(row["checkpoint_json"]) if row else None

    def set_run_status(
        self,
        run_id: str,
        status: RunStatus,
        terminal_reason: str = "",
    ) -> None:
        with self._lock, self._connection() as connection:
            connection.execute(
                """
                UPDATE runtime_v3_runs
                SET status = ?, terminal_reason = ?, updated_at = ?
                WHERE run_id = ?
                """,
                (status.value, terminal_reason, _utc_now().isoformat(), run_id),
            )

    def run_row(self, run_id: str) -> dict[str, object]:
        with self._connection() as connection:
            row = connection.execute(
                "SELECT * FROM runtime_v3_runs WHERE run_id = ?",
                (run_id,),
            ).fetchone()
        if row is None:
            raise EventStoreError(f"unknown run: {run_id}")
        return dict(row)

    def projection_snapshot(self, run_id: str) -> dict[str, object]:
        """Read task, row state and events from one SQLite snapshot."""

        with self._lock, self._connection() as connection:
            connection.execute("BEGIN")
            try:
                run = connection.execute(
                    "SELECT * FROM runtime_v3_runs WHERE run_id = ?",
                    (run_id,),
                ).fetchone()
                if run is None:
                    raise EventStoreError(f"unknown run: {run_id}")
                rows = connection.execute(
                    """
                    SELECT * FROM runtime_v3_events
                    WHERE run_id = ? ORDER BY sequence
                    """,
                    (run_id,),
                ).fetchall()
                connection.commit()
            except Exception:
                connection.rollback()
                raise
        _verify_event_rows(rows)
        return {
            "task": TaskSpec.model_validate_json(run["task_json"]),
            "run_row": dict(run),
            "events": tuple(self._event_from_row(row) for row in rows),
        }

    def task(self, run_id: str) -> TaskSpec:
        row = self.run_row(run_id)
        return TaskSpec.model_validate_json(str(row["task_json"]))

    def list_runs(self, *, limit: int = 100) -> tuple[dict[str, object], ...]:
        with self._connection() as connection:
            rows = connection.execute(
                """
                SELECT * FROM runtime_v3_runs
                ORDER BY updated_at DESC
                LIMIT ?
                """,
                (max(1, min(int(limit), 500)),),
            ).fetchall()
        return tuple(dict(row) for row in rows)

    def runs_by_statuses(
        self,
        statuses: Sequence[RunStatus | str],
        *,
        updated_before: datetime | None = None,
    ) -> tuple[dict[str, object], ...]:
        """Return every matching Run without a silent recency-window truncation."""

        values = tuple(
            dict.fromkeys(
                str(getattr(item, "value", item) or "").strip()
                for item in statuses
                if str(getattr(item, "value", item) or "").strip()
            )
        )
        if not values:
            return ()
        placeholders = ",".join("?" for _ in values)
        clause = f"status IN ({placeholders})"
        parameters: list[object] = list(values)
        if updated_before is not None:
            cutoff = (
                updated_before
                if updated_before.tzinfo is not None
                else updated_before.replace(tzinfo=timezone.utc)
            ).astimezone(timezone.utc)
            clause += " AND updated_at < ?"
            parameters.append(cutoff.isoformat())
        with self._connection() as connection:
            rows = connection.execute(
                f"""
                SELECT * FROM runtime_v3_runs
                WHERE {clause}
                ORDER BY updated_at, run_id
                """,
                parameters,
            ).fetchall()
        return tuple(dict(row) for row in rows)

    def scan_runs(self) -> tuple[dict[str, object], ...]:
        """Return all run rows for internal, rebuildable product projections."""

        with self._connection() as connection:
            rows = connection.execute(
                "SELECT * FROM runtime_v3_runs ORDER BY updated_at DESC"
            ).fetchall()
        return tuple(dict(row) for row in rows)

    def close(self) -> None:
        return None
