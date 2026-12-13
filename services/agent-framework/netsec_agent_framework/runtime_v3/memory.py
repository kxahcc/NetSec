from __future__ import annotations

import hashlib
import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Mapping

from netsec_runtime_v3_contracts import Observation, TaskSpec

from .context import _redact


def _scope_key(task: TaskSpec) -> str:
    engagement_id = str(task.metadata.get("engagement_id") or "").strip()
    return engagement_id or f"target:{task.target.strip()}"


def _memory_candidate(observation: Observation) -> bool:
    return bool(
        observation.evidence_refs
        or observation.artifact_refs
        or observation.payload.get("remember") is True
    )


def _memory_id(
    task: TaskSpec,
    run_id: str,
    observation: Observation,
) -> str:
    digest = hashlib.sha256(
        f"{_scope_key(task)}|{run_id}|{observation.observation_id}".encode(
            "utf-8"
        )
    ).hexdigest()
    return f"memory-{digest[:24]}"


def _record(
    task: TaskSpec,
    run_id: str,
    observation: Observation,
) -> dict[str, str]:
    artifact_ids = tuple(
        ref.artifact.artifact_id
        for ref in observation.evidence_refs
        if ref.artifact is not None
    ) + tuple(ref.artifact_id for ref in observation.artifact_refs)
    return {
        "memory_id": _memory_id(task, run_id, observation),
        "scope": _scope_key(task),
        "kind": _redact(observation.kind),
        "target": _redact(observation.target),
        "summary": _redact(observation.summary[:800]),
        "source_run_id": run_id,
        "source_observation_id": observation.observation_id,
        "artifact_ids": ",".join(dict.fromkeys(artifact_ids)),
        "created_at": observation.observed_at.isoformat(),
    }


class NullMemoryPort:
    def recall(
        self,
        *,
        task: TaskSpec,
        run_id: str,
        step: int,
        limit: int = 8,
    ) -> tuple[Mapping[str, Any], ...]:
        del task, run_id, step, limit
        return ()

    def remember(
        self,
        *,
        task: TaskSpec,
        run_id: str,
        observation: Observation,
    ) -> None:
        del task, run_id, observation


class InMemoryMemoryPort:
    def __init__(self) -> None:
        self._records: list[dict[str, str]] = []
        self._lock = threading.RLock()

    def remember(
        self,
        *,
        task: TaskSpec,
        run_id: str,
        observation: Observation,
    ) -> None:
        if not _memory_candidate(observation):
            return
        record = _record(task, run_id, observation)
        with self._lock:
            if any(item["memory_id"] == record["memory_id"] for item in self._records):
                return
            self._records.append(record)

    def recall(
        self,
        *,
        task: TaskSpec,
        run_id: str,
        step: int,
        limit: int = 8,
    ) -> tuple[Mapping[str, Any], ...]:
        del run_id, step
        scope = _scope_key(task)
        with self._lock:
            rows = [
                item
                for item in reversed(self._records)
                if item["scope"] == scope
                and (
                    not task.target
                    or not item["target"]
                    or item["target"] == task.target
                )
            ]
        return tuple(dict(item) for item in rows[: max(0, limit)])


class SQLiteMemoryPort:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        with self._connection() as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS runtime_v3_memory (
                    memory_id TEXT PRIMARY KEY,
                    scope_key TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    target TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    source_run_id TEXT NOT NULL,
                    source_observation_id TEXT NOT NULL,
                    artifact_ids TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_runtime_v3_memory_scope "
                "ON runtime_v3_memory(scope_key, created_at DESC)"
            )

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=30)
        connection.row_factory = sqlite3.Row
        return connection

    @contextmanager
    def _connection(self):
        connection = self._connect()
        try:
            with connection:
                yield connection
        finally:
            connection.close()

    def remember(
        self,
        *,
        task: TaskSpec,
        run_id: str,
        observation: Observation,
    ) -> None:
        if not _memory_candidate(observation):
            return
        record = _record(task, run_id, observation)
        with self._lock, self._connection() as connection:
            connection.execute(
                """
                INSERT OR IGNORE INTO runtime_v3_memory (
                    memory_id, scope_key, kind, target, summary,
                    source_run_id, source_observation_id, artifact_ids,
                    created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record["memory_id"],
                    record["scope"],
                    record["kind"],
                    record["target"],
                    record["summary"],
                    record["source_run_id"],
                    record["source_observation_id"],
                    record["artifact_ids"],
                    record["created_at"],
                ),
            )

    def recall(
        self,
        *,
        task: TaskSpec,
        run_id: str,
        step: int,
        limit: int = 8,
    ) -> tuple[Mapping[str, Any], ...]:
        del run_id, step
        scope = _scope_key(task)
        with self._lock, self._connection() as connection:
            rows = connection.execute(
                """
                SELECT memory_id, kind, target, summary, source_run_id, created_at
                FROM runtime_v3_memory
                WHERE scope_key = ? AND (? = '' OR target = '' OR target = ?)
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (scope, task.target, task.target, max(0, limit)),
            ).fetchall()
        return tuple(dict(row) for row in rows)
