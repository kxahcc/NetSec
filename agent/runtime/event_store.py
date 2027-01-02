from __future__ import annotations

import hashlib
import json
import math
import sqlite3
import threading
import time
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

    def __init__(
        self,
        path: str | Path,
        *,
        read_only: bool = False,
    ) -> None:
        self.path = Path(path)
        self.read_only = bool(read_only)
        if self.read_only:
            if not self.path.is_file():
                raise FileNotFoundError(self.path)
        else:
            self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        if not self.read_only:
            self._initialize()

    def _connect(self) -> sqlite3.Connection:
        if self.read_only:
            uri = self.path.resolve().as_uri() + "?mode=ro"
            connection = sqlite3.connect(
                uri,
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

    def _initialize(self) -> None:
        with self._lock:
            for attempt in range(20):
                try:
                    self._initialize_once()
                    return
                except sqlite3.OperationalError as exc:
                    detail = str(exc).casefold()
                    if (
                        attempt >= 19
                        or ("locked" not in detail and "busy" not in detail)
                    ):
                        raise
                    time.sleep(min(0.05 * (attempt + 1), 0.5))

    def _initialize_once(self) -> None:
        with self._connection() as connection:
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
                CREATE TABLE IF NOT EXISTS runtime_v3_task_goals (
                    run_id TEXT NOT NULL,
                    goal_id TEXT NOT NULL,
                    title TEXT NOT NULL,
                    description TEXT NOT NULL,
                    scope_targets_json TEXT NOT NULL,
                    acceptance_conditions_json TEXT NOT NULL,
                    constraints_json TEXT NOT NULL,
                    constraints_locked INTEGER NOT NULL DEFAULT 0,
                    status TEXT NOT NULL,
                    row_version INTEGER NOT NULL,
                    created_sequence INTEGER NOT NULL,
                    updated_sequence INTEGER NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (run_id, goal_id),
                    FOREIGN KEY (run_id) REFERENCES runtime_v3_runs(run_id)
                );
                CREATE TABLE IF NOT EXISTS runtime_v3_task_facts (
                    run_id TEXT NOT NULL,
                    fact_id TEXT NOT NULL,
                    intent_id TEXT NOT NULL DEFAULT '',
                    trust_level TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    normalized_value_json TEXT NOT NULL,
                    target TEXT NOT NULL,
                    target_generation INTEGER NOT NULL,
                    observation_id TEXT NOT NULL,
                    evidence_ids_json TEXT NOT NULL,
                    artifact_refs_json TEXT NOT NULL,
                    source_capability TEXT NOT NULL,
                    rule_id TEXT NOT NULL DEFAULT '',
                    rule_version TEXT NOT NULL DEFAULT '',
                    derived_from_fact_ids_json TEXT NOT NULL,
                    authority_record_id TEXT NOT NULL DEFAULT '',
                    reopen_conditions_json TEXT NOT NULL,
                    fingerprint TEXT NOT NULL,
                    stale INTEGER NOT NULL DEFAULT 0,
                    row_version INTEGER NOT NULL,
                    created_sequence INTEGER NOT NULL,
                    updated_sequence INTEGER NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (run_id, fact_id),
                    FOREIGN KEY (run_id) REFERENCES runtime_v3_runs(run_id)
                );
                CREATE TABLE IF NOT EXISTS runtime_v3_task_intents (
                    run_id TEXT NOT NULL,
                    intent_id TEXT NOT NULL,
                    goal_id TEXT NOT NULL,
                    title TEXT NOT NULL,
                    hypothesis TEXT NOT NULL,
                    target TEXT NOT NULL,
                    target_generation INTEGER NOT NULL,
                    effect_class TEXT NOT NULL,
                    prerequisites_json TEXT NOT NULL,
                    requested_budget_json TEXT NOT NULL,
                    priority INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    blocked_reason TEXT NOT NULL DEFAULT '',
                    attempts INTEGER NOT NULL DEFAULT 0,
                    fencing_token INTEGER NOT NULL DEFAULT 0,
                    current_lease_id TEXT NOT NULL DEFAULT '',
                    reserved_budget_json TEXT NOT NULL,
                    reconciled_usage_json TEXT NOT NULL,
                    row_version INTEGER NOT NULL,
                    created_sequence INTEGER NOT NULL,
                    updated_sequence INTEGER NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (run_id, intent_id),
                    FOREIGN KEY (run_id) REFERENCES runtime_v3_runs(run_id)
                );
                CREATE TABLE IF NOT EXISTS runtime_v3_task_intent_edges (
                    run_id TEXT NOT NULL,
                    intent_id TEXT NOT NULL,
                    depends_on_intent_id TEXT NOT NULL,
                    dependency_kind TEXT NOT NULL,
                    row_version INTEGER NOT NULL,
                    created_sequence INTEGER NOT NULL,
                    updated_sequence INTEGER NOT NULL,
                    PRIMARY KEY (run_id, intent_id, depends_on_intent_id),
                    FOREIGN KEY (run_id) REFERENCES runtime_v3_runs(run_id)
                );
                CREATE TABLE IF NOT EXISTS runtime_v3_task_hints (
                    run_id TEXT NOT NULL,
                    hint_id TEXT NOT NULL,
                    source TEXT NOT NULL,
                    message TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    intent_id TEXT NOT NULL DEFAULT '',
                    target_generation INTEGER NOT NULL,
                    kind TEXT NOT NULL,
                    consumes_budget INTEGER NOT NULL DEFAULT 0,
                    drained_at TEXT,
                    row_version INTEGER NOT NULL,
                    created_sequence INTEGER NOT NULL,
                    updated_sequence INTEGER NOT NULL,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (run_id, hint_id),
                    FOREIGN KEY (run_id) REFERENCES runtime_v3_runs(run_id)
                );
                CREATE TABLE IF NOT EXISTS runtime_v3_task_leases (
                    run_id TEXT NOT NULL,
                    lease_id TEXT NOT NULL,
                    intent_id TEXT NOT NULL,
                    worker_instance_id TEXT NOT NULL,
                    attempt INTEGER NOT NULL,
                    fencing_token INTEGER NOT NULL,
                    effect_class TEXT NOT NULL,
                    target TEXT NOT NULL,
                    target_generation INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    acquired_at TEXT NOT NULL,
                    heartbeat_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    reserved_budget_json TEXT NOT NULL,
                    reconciled_usage_json TEXT NOT NULL,
                    reservation_status TEXT NOT NULL,
                    row_version INTEGER NOT NULL,
                    created_sequence INTEGER NOT NULL,
                    updated_sequence INTEGER NOT NULL,
                    PRIMARY KEY (run_id, lease_id),
                    FOREIGN KEY (run_id) REFERENCES runtime_v3_runs(run_id)
                );
                CREATE TABLE IF NOT EXISTS runtime_v3_task_worker_traces (
                    run_id TEXT NOT NULL,
                    trace_id TEXT NOT NULL,
                    intent_id TEXT NOT NULL,
                    worker_instance_id TEXT NOT NULL,
                    lease_id TEXT NOT NULL,
                    fencing_token INTEGER NOT NULL,
                    target_generation INTEGER NOT NULL,
                    summary TEXT NOT NULL,
                    trace_sha256 TEXT NOT NULL,
                    tool_calls INTEGER NOT NULL,
                    model_calls INTEGER NOT NULL,
                    usage_json TEXT NOT NULL,
                    evidence_ids_json TEXT NOT NULL,
                    artifact_refs_json TEXT NOT NULL,
                    unresolved_questions_json TEXT NOT NULL,
                    row_version INTEGER NOT NULL,
                    created_sequence INTEGER NOT NULL,
                    updated_sequence INTEGER NOT NULL,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (run_id, trace_id),
                    FOREIGN KEY (run_id) REFERENCES runtime_v3_runs(run_id)
                );
                CREATE INDEX IF NOT EXISTS ix_runtime_v3_runs_status_updated
                ON runtime_v3_runs(status, updated_at);
                CREATE INDEX IF NOT EXISTS ix_runtime_v3_task_facts_chain
                ON runtime_v3_task_facts(run_id, trust_level, stale);
                CREATE INDEX IF NOT EXISTS ix_runtime_v3_task_intents_status
                ON runtime_v3_task_intents(run_id, status, priority);
                CREATE UNIQUE INDEX IF NOT EXISTS ix_runtime_v3_task_active_intent_lease
                ON runtime_v3_task_leases(run_id, intent_id)
                WHERE status = 'active';
                CREATE INDEX IF NOT EXISTS ix_runtime_v3_task_leases_target_status
                ON runtime_v3_task_leases(run_id, target, status);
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
        """Explicitly extend a terminal run's step budget before a resume."""

        return self.extend_run_budget(run_id, max_steps=max_steps)

    def extend_run_budget(
        self,
        run_id: str,
        *,
        max_steps: int | None = None,
        max_cost_usd: float | None = None,
        max_uncached_tokens: int | None = None,
        max_tool_calls: int | None = None,
        max_total_tokens: int | None = None,
    ) -> TaskSpec:
        """Atomically raise a terminal run's ceilings before an operator resume.

        A run's task identity is immutable. Only its operator-approved budget
        ceilings may be raised; every call records previous/effective values so
        a resume can bind the extension into the durable event stream.
        """

        requested_steps = int(max_steps) if max_steps is not None else None
        requested_cost = float(max_cost_usd) if max_cost_usd is not None else None
        requested_uncached = (
            int(max_uncached_tokens) if max_uncached_tokens is not None else None
        )
        requested_tools = (
            int(max_tool_calls) if max_tool_calls is not None else None
        )
        requested_total = (
            int(max_total_tokens) if max_total_tokens is not None else None
        )
        supplied = {
            "max_steps": requested_steps,
            "max_cost_usd": requested_cost,
            "max_uncached_tokens": requested_uncached,
            "max_tool_calls": requested_tools,
            "max_total_tokens": requested_total,
        }
        if not any(value is not None for value in supplied.values()):
            raise ValueError("budget extension requires at least one higher ceiling")
        if requested_steps is not None and requested_steps <= 0:
            raise ValueError("max_steps must be positive")
        if requested_cost is not None and (
            not math.isfinite(requested_cost) or requested_cost <= 0
        ):
            raise ValueError("max_cost_usd must be a positive finite number")
        for key, value in (
            ("max_uncached_tokens", requested_uncached),
            ("max_tool_calls", requested_tools),
            ("max_total_tokens", requested_total),
        ):
            if value is not None and value <= 0:
                raise ValueError(f"{key} must be positive")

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
                metadata = dict(task.metadata)
                current_steps = int(metadata.get("max_steps") or 96)
                previous: dict[str, int | float | None] = {
                    "max_steps": current_steps,
                    "max_cost_usd": None,
                    "max_uncached_tokens": None,
                    "max_tool_calls": None,
                    "max_total_tokens": None,
                }

                manifest_raw = metadata.get("execution_budget")
                manifest = (
                    dict(manifest_raw) if isinstance(manifest_raw, Mapping) else {}
                )
                run_limits = dict(manifest.get("run_limits") or {})
                role_limits_map = dict(manifest.get("agent_limits_by_role") or {})
                root_role = str(manifest.get("root_role") or "")
                root_limits = dict(role_limits_map.get(root_role) or {})
                policy = dict(metadata.get("run_budget_policy") or {})

                def positive_float(value: object) -> float:
                    try:
                        parsed = float(value)  # type: ignore[arg-type]
                    except (TypeError, ValueError, OverflowError):
                        return 0.0
                    return parsed if math.isfinite(parsed) and parsed > 0 else 0.0

                def positive_int(value: object) -> int:
                    try:
                        parsed = int(value)  # type: ignore[arg-type]
                    except (TypeError, ValueError, OverflowError):
                        return 0
                    return parsed if parsed > 0 else 0

                def effective_positive(
                    run_value: object,
                    role_value: object,
                    policy_value: object = None,
                    *,
                    integer: bool,
                ) -> int | float | None:
                    parser = positive_int if integer else positive_float
                    values = [
                        parsed
                        for parsed in (
                            parser(run_value),
                            parser(role_value),
                            parser(policy_value),
                        )
                        if parsed > 0
                    ]
                    return min(values) if values else None

                previous["max_cost_usd"] = effective_positive(
                    run_limits.get("max_cost_usd"),
                    root_limits.get("max_cost_usd"),
                    policy.get("max_cost_usd"),
                    integer=False,
                )
                previous["max_uncached_tokens"] = effective_positive(
                    run_limits.get("max_uncached_tokens"),
                    None,
                    policy.get("max_uncached_tokens"),
                    integer=True,
                )
                previous["max_tool_calls"] = effective_positive(
                    run_limits.get("max_tool_calls"),
                    root_limits.get("max_tool_calls"),
                    policy.get("max_tool_calls"),
                    integer=True,
                )
                previous["max_total_tokens"] = effective_positive(
                    run_limits.get("max_total_tokens"),
                    root_limits.get("max_total_tokens"),
                    policy.get("max_total_tokens"),
                    integer=True,
                )
                effective = dict(previous)

                budget_fields_requested = any(
                    value is not None
                    for value in (
                        requested_cost,
                        requested_uncached,
                        requested_tools,
                        requested_total,
                    )
                )
                if budget_fields_requested and not manifest:
                    raise ValueError("run has no frozen execution budget to extend")

                if requested_steps is not None:
                    if requested_steps <= current_steps:
                        raise ValueError(
                            "max_steps must increase beyond the current bound "
                            f"{current_steps}"
                        )
                    metadata["max_steps"] = requested_steps
                    metadata["max_steps_revised_from"] = current_steps
                    effective["max_steps"] = requested_steps

                def extend_limited(
                    *,
                    key: str,
                    requested_value: int | float,
                    integer: bool,
                ) -> None:
                    current_value = previous[key]
                    if current_value is None:
                        raise ValueError(
                            f"{key} is currently unlimited and cannot be extended"
                        )
                    if requested_value <= current_value:
                        bound = (
                            f"{current_value:g}"
                            if isinstance(current_value, float)
                            else str(current_value)
                        )
                        raise ValueError(
                            f"{key} must increase beyond the current bound {bound}"
                        )
                    if integer:
                        run_limits[key] = int(requested_value)
                    else:
                        run_limits[key] = round(float(requested_value), 6)
                    effective[key] = requested_value

                if requested_cost is not None:
                    extend_limited(
                        key="max_cost_usd",
                        requested_value=requested_cost,
                        integer=False,
                    )
                    local_cost = positive_float(root_limits.get("max_cost_usd"))
                    if local_cost > 0 and local_cost < requested_cost:
                        root_limits["max_cost_usd"] = requested_cost

                if requested_uncached is not None:
                    extend_limited(
                        key="max_uncached_tokens",
                        requested_value=requested_uncached,
                        integer=True,
                    )

                if requested_tools is not None:
                    extend_limited(
                        key="max_tool_calls",
                        requested_value=requested_tools,
                        integer=True,
                    )
                    local_tools = positive_int(root_limits.get("max_tool_calls"))
                    if local_tools > 0 and local_tools < requested_tools:
                        root_limits["max_tool_calls"] = requested_tools

                if requested_total is not None:
                    extend_limited(
                        key="max_total_tokens",
                        requested_value=requested_total,
                        integer=True,
                    )
                    local_total = positive_int(root_limits.get("max_total_tokens"))
                    if local_total > 0 and local_total < requested_total:
                        root_limits["max_total_tokens"] = requested_total

                if budget_fields_requested:
                    manifest["run_limits"] = run_limits
                    if root_role and root_limits:
                        role_limits_map[root_role] = root_limits
                    manifest["agent_limits_by_role"] = role_limits_map
                    metadata["execution_budget"] = manifest
                    for key in (
                        "max_cost_usd",
                        "max_uncached_tokens",
                        "max_tool_calls",
                        "max_total_tokens",
                    ):
                        if effective[key] is not None:
                            policy[key] = effective[key]
                    metadata["run_budget_policy"] = policy

                history = list(metadata.get("budget_extensions") or ())
                history.append(
                    {
                        "extended_at": _utc_now().isoformat(),
                        "previous": previous,
                        "effective": effective,
                    }
                )
                metadata["budget_extensions"] = history[-20:]
                updated = task.model_copy(update={"metadata": metadata})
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

    def rebind_run_ephemeral_target(
        self,
        run_id: str,
        task: TaskSpec,
    ) -> TaskSpec:
        """Bind a newer platform-owned disposable target generation.

        This is intentionally narrower than a general TaskSpec update.  It is
        valid only while a recoverable terminal Run (or a resume interrupted
        before its worker started) replaces a destroyed ephemeral target.
        Every business, model, scope, policy and budget field must stay equal.
        """

        with self._lock, self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                row = connection.execute(
                    "SELECT status, terminal_reason, task_json "
                    "FROM runtime_v3_runs WHERE run_id = ?",
                    (run_id,),
                ).fetchone()
                if row is None:
                    raise EventStoreError(f"unknown run: {run_id}")
                terminal_reason = str(row["terminal_reason"] or "")
                eligible = terminal_reason in {
                    TerminationReason.PROVIDER_FAILED.value,
                    TerminationReason.MODEL_PROTOCOL_FAILED.value,
                    TerminationReason.PLATFORM_FAILED.value,
                    TerminationReason.BUDGET_EXHAUSTED.value,
                }
                if not eligible and str(row["status"] or "") == RunStatus.RUNNING.value:
                    state_rows = connection.execute(
                        "SELECT event_type FROM runtime_v3_events "
                        "WHERE run_id = ? AND event_type IN (?, ?, ?) "
                        "ORDER BY sequence DESC LIMIT 2",
                        (
                            run_id,
                            RunEventType.RUN_FINISHED.value,
                            RunEventType.RUN_CANCELLED.value,
                            RunEventType.RUN_RESUMED.value,
                        ),
                    ).fetchall()
                    eligible = (
                        len(state_rows) == 2
                        and state_rows[0]["event_type"]
                        == RunEventType.RUN_RESUMED.value
                        and state_rows[1]["event_type"]
                        in {
                            RunEventType.RUN_FINISHED.value,
                            RunEventType.RUN_CANCELLED.value,
                        }
                    )
                if not eligible:
                    raise TerminalStateConflict(
                        f"run {run_id} is not eligible for ephemeral target rebind"
                    )

                previous = TaskSpec.model_validate_json(row["task_json"])
                if (
                    previous.target_lifecycle.value != "ephemeral"
                    or task.target_lifecycle.value != "ephemeral"
                ):
                    raise RunIdentityConflict(
                        "ephemeral target rebind requires an ephemeral TaskSpec"
                    )
                before = previous.model_dump(mode="json")
                after = task.model_dump(mode="json")
                allowed_metadata = {
                    "target_lifecycle_handle",
                    "scope_targets",
                }
                for key in sorted(set(before) | set(after)):
                    if key in {"target", "metadata"}:
                        continue
                    if before.get(key) != after.get(key):
                        raise RunIdentityConflict(
                            f"ephemeral target rebind cannot change {key}"
                        )
                before_metadata = dict(before.get("metadata") or {})
                after_metadata = dict(after.get("metadata") or {})
                for key in sorted(set(before_metadata) | set(after_metadata)):
                    if key in allowed_metadata:
                        continue
                    if before_metadata.get(key) != after_metadata.get(key):
                        raise RunIdentityConflict(
                            "ephemeral target rebind cannot change metadata "
                            + key
                        )
                old_handle = before_metadata.get("target_lifecycle_handle")
                new_handle = after_metadata.get("target_lifecycle_handle")
                if not isinstance(old_handle, Mapping) or not isinstance(
                    new_handle, Mapping
                ):
                    raise RunIdentityConflict(
                        "ephemeral target rebind requires both target handles"
                    )
                for key in (
                    "schema_version",
                    "lifecycle",
                    "owner",
                    "engine",
                    "runtime",
                    "run_id",
                    "adapter_id",
                    "container_name",
                    "network_name",
                    "spec_sha256",
                ):
                    if old_handle.get(key) != new_handle.get(key):
                        raise RunIdentityConflict(
                            "ephemeral target rebind cannot change handle " + key
                        )
                try:
                    old_generation = int(old_handle.get("generation") or 1)
                    new_generation = int(new_handle.get("generation") or 1)
                except (TypeError, ValueError) as exc:
                    raise RunIdentityConflict(
                        "ephemeral target generation must be an integer"
                    ) from exc
                if new_generation <= old_generation:
                    raise RunIdentityConflict(
                        "ephemeral target rebind requires a newer generation"
                    )
                new_target = str(after.get("target") or "").strip()
                if not new_target or str(new_handle.get("target") or "") != new_target:
                    raise RunIdentityConflict(
                        "ephemeral target handle does not match the rebound target"
                    )
                if after_metadata.get("scope_targets") != [new_target]:
                    raise RunIdentityConflict(
                        "ephemeral target rebind must bind exactly the new target"
                    )
                connection.execute(
                    "UPDATE runtime_v3_runs SET task_json = ?, updated_at = ? "
                    "WHERE run_id = ?",
                    (
                        _canonical_json(after),
                        _utc_now().isoformat(),
                        run_id,
                    ),
                )
                connection.commit()
                return task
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
        if event_type.value.startswith("task."):
            raise EventStoreError(
                "TaskBoard events must be appended through TaskBoardStore.apply"
            )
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
                    if (
                        previous_reason == TerminationReason.BUDGET_EXHAUSTED.value
                        or payload.get("budget_extension") is not None
                    ):
                        task = TaskSpec.model_validate_json(current_run["task_json"])
                        current_bound = int(task.metadata.get("max_steps") or 96)
                        requested_bound = int(payload.get("max_steps") or 0)
                        stored_history = task.metadata.get("budget_extensions")
                        stored_extension = (
                            stored_history[-1]
                            if isinstance(stored_history, list)
                            and stored_history
                            and isinstance(stored_history[-1], Mapping)
                            else None
                        )
                        event_extension = payload.get("budget_extension")
                        previous_limits = (
                            stored_extension.get("previous")
                            if isinstance(stored_extension, Mapping)
                            else None
                        )
                        effective_limits = (
                            stored_extension.get("effective")
                            if isinstance(stored_extension, Mapping)
                            else None
                        )
                        increased = (
                            isinstance(previous_limits, Mapping)
                            and isinstance(effective_limits, Mapping)
                            and any(
                                isinstance(effective_limits.get(key), (int, float))
                                and isinstance(previous_limits.get(key), (int, float))
                                and effective_limits[key] > previous_limits[key]
                                for key in (
                                    "max_steps",
                                    "max_cost_usd",
                                    "max_uncached_tokens",
                                    "max_tool_calls",
                                    "max_total_tokens",
                                )
                            )
                        )
                        extension_valid = (
                            stored_extension is not None
                            and isinstance(event_extension, Mapping)
                            and dict(event_extension) == dict(stored_extension)
                            and increased
                        )
                        if previous_reason == TerminationReason.BUDGET_EXHAUSTED.value and (
                            requested_bound != current_bound
                            or not extension_valid
                        ):
                            raise TerminalStateConflict(
                                "budget-exhausted resume requires an explicit "
                                "budget extension"
                            )
                        if (
                            previous_reason != TerminationReason.BUDGET_EXHAUSTED.value
                            and not extension_valid
                        ):
                            raise TerminalStateConflict(
                                "resume budget extension does not match the stored "
                                "operator extension"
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

    def events_in_transaction(
        self,
        connection: sqlite3.Connection,
        run_id: str,
    ) -> tuple[RunEvent, ...]:
        """Read and verify the complete event chain on a caller-owned connection."""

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
        if not rows:
            raise EventStoreError(f"run {run_id} has no durable events")
        _verify_event_rows(rows)
        return tuple(self._event_from_row(row) for row in rows)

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

    @contextmanager
    def transaction(self):
        """Yield one SQLite connection inside a single ``BEGIN IMMEDIATE``."""

        with self._lock, self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                yield connection
                connection.commit()
            except Exception:
                connection.rollback()
                raise

    @staticmethod
    def _verify_task_board_event_row(row: sqlite3.Row) -> RunEvent:
        payload_sha256 = _sha256(str(row["payload_json"]))
        if payload_sha256 != str(row["payload_sha256"]):
            raise EventStoreError(
                f"event payload hash mismatch at sequence {row['sequence']}"
            )
        expected_event_id = _sha256(
            f"{row['run_id']}|{row['sequence']}|{row['event_type']}|"
            f"{payload_sha256}"
        )[:32]
        if expected_event_id != str(row["event_id"]):
            raise EventStoreError(
                f"event id mismatch at sequence {row['sequence']}"
            )
        return RuntimeV3SQLiteStore._event_from_row(row)

    def task_board_event_by_idempotency_in_transaction(
        self,
        connection: sqlite3.Connection,
        run_id: str,
        idempotency_key: str,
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
        if not str(row["event_type"]).startswith("task."):
            raise IdempotencyConflict(
                f"idempotency key is not a TaskBoard event: {idempotency_key}"
            )
        return self._verify_task_board_event_row(row)

    def task_board_events_by_correlation_in_transaction(
        self,
        connection: sqlite3.Connection,
        run_id: str,
        correlation_id: str,
    ) -> tuple[RunEvent, ...]:
        if not correlation_id:
            return ()
        rows = connection.execute(
            """
            SELECT * FROM runtime_v3_events
            WHERE run_id = ? AND correlation_id = ?
              AND event_type LIKE 'task.%'
            ORDER BY sequence
            """,
            (run_id, correlation_id),
        ).fetchall()
        return tuple(self._verify_task_board_event_row(row) for row in rows)

    def append_task_board_event_in_transaction(
        self,
        connection: sqlite3.Connection,
        run_id: str,
        event_type: RunEventType,
        payload: Mapping[str, object],
        *,
        actor: str,
        correlation_id: str,
        idempotency_key: str,
    ) -> RunEvent:
        """Append one TaskBoard event inside a caller-owned transaction.

        TaskBoardStore uses this method after validating state so the
        normalized TaskBoard rows and this Run event commit or roll back
        together.
        """

        if not event_type.value.startswith("task."):
            raise EventStoreError(
                f"TaskBoard transaction cannot append {event_type.value}"
            )
        if not idempotency_key:
            raise EventStoreError("TaskBoard events require an idempotency key")
        payload_json = _canonical_json(dict(payload))
        payload_sha256 = _sha256(payload_json)
        existing = self._existing_idempotent_event(
            connection,
            run_id,
            idempotency_key,
            payload_sha256,
        )
        if existing is not None:
            return existing
        run_row = connection.execute(
            "SELECT status FROM runtime_v3_runs WHERE run_id = ?",
            (run_id,),
        ).fetchone()
        if run_row is None:
            raise EventStoreError(f"unknown run: {run_id}")
        if str(run_row["status"]) in {
            RunStatus.SUCCEEDED.value,
            RunStatus.PARTIAL.value,
            RunStatus.FAILED.value,
            RunStatus.CANCELLED.value,
        }:
            raise TerminalStateConflict(
                f"run {run_id} is already terminal: {run_row['status']}"
            )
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
            if min_sequence != 1 or event_count != max_sequence - min_sequence + 1:
                raise EventStoreError(
                    f"event sequence is not contiguous for run {run_id}"
                )
        last = connection.execute(
            """
            SELECT * FROM runtime_v3_events
            WHERE run_id = ?
            ORDER BY sequence DESC LIMIT 1
            """,
            (run_id,),
        ).fetchone()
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
                 occurred_at, actor, correlation_id, idempotency_key,
                 action_id, observation_id, evidence_id, payload_json,
                 payload_sha256, prev_event_sha256)
            VALUES (?, ?, ?, ?, 'netsec.runtime_v3_event/1', ?,
                    ?, ?, ?, '', '', '', ?, ?, ?)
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
                payload_json,
                payload_sha256,
                prev_event_sha256,
            ),
        )
        connection.execute(
            "UPDATE runtime_v3_runs SET updated_at = ? WHERE run_id = ?",
            (occurred_at, run_id),
        )
        return RunEvent(
            event_id=event_id,
            run_id=run_id,
            sequence=sequence,
            event_type=event_type,
            occurred_at=occurred_at,
            actor=actor,
            correlation_id=correlation_id,
            idempotency_key=idempotency_key,
            payload=dict(payload),
            payload_sha256=payload_sha256,
            prev_event_sha256=prev_event_sha256,
        )

    def close(self) -> None:
        return None
