"""Immutable project configuration snapshot persistence."""

from __future__ import annotations

import json
import sqlite3
from typing import Any, Callable, Mapping
from uuid import uuid4

from netsec_v2_contracts import ScopePolicySnapshot

from .runtime_v3_product_models import (
    ProjectConfigSnapshot,
    ProjectResourcePolicy,
    utc_now,
)
from .runtime_v3_product_store_helpers import parse_dt
from .runtime_v3_product_utils import canonical_json, canonical_sha256


PROJECT_CONFIG_SCHEMA = """
CREATE TABLE IF NOT EXISTS runtime_v3_project_snapshots (
    project_id TEXT NOT NULL,
    version INTEGER NOT NULL,
    config_snapshot_id TEXT NOT NULL UNIQUE,
    engagement_id TEXT NOT NULL,
    scope_snapshot_id TEXT NOT NULL,
    scope_json TEXT NOT NULL,
    resource_policy_json TEXT NOT NULL,
    policy_sha256 TEXT NOT NULL,
    config_sha256 TEXT NOT NULL,
    previous_config_snapshot_id TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    actor_id TEXT NOT NULL DEFAULT 'platform',
    reason TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (project_id, version)
);
CREATE INDEX IF NOT EXISTS ix_rv3_project_snapshots_project
ON runtime_v3_project_snapshots(project_id, version DESC);
"""


class ProjectConfigStoreMixin:
    _lock: Any

    def _connection(self):  # pragma: no cover - provided by composite store
        raise NotImplementedError

    @staticmethod
    def _config_from_row(row: Mapping[str, Any]) -> ProjectConfigSnapshot:
        return ProjectConfigSnapshot(
            project_id=str(row["project_id"]),
            engagement_id=str(row["engagement_id"]),
            config_snapshot_id=str(row["config_snapshot_id"]),
            version=int(row["version"]),
            scope_snapshot=ScopePolicySnapshot.model_validate(
                json.loads(row["scope_json"])
            ),
            resource_policy=ProjectResourcePolicy.model_validate(
                json.loads(row["resource_policy_json"])
            ),
            policy_sha256=str(row["policy_sha256"]),
            config_sha256=str(row["config_sha256"]),
            previous_config_snapshot_id=str(
                row["previous_config_snapshot_id"] or ""
            ),
            created_at=parse_dt(str(row["created_at"])),
            actor_id=str(row["actor_id"] or "platform"),
            reason=str(row["reason"] or ""),
        )

    def latest_config_snapshot(self, project_id: str) -> ProjectConfigSnapshot | None:
        with self._connection() as connection:
            row = connection.execute(
                """
                SELECT * FROM runtime_v3_project_snapshots
                WHERE project_id = ? ORDER BY version DESC LIMIT 1
                """,
                (project_id,),
            ).fetchone()
        return self._config_from_row(row) if row is not None else None

    def get_config_snapshot(
        self,
        project_id: str,
        config_snapshot_id: str,
    ) -> ProjectConfigSnapshot:
        with self._connection() as connection:
            row = connection.execute(
                """
                SELECT * FROM runtime_v3_project_snapshots
                WHERE project_id = ? AND config_snapshot_id = ?
                """,
                (project_id, config_snapshot_id),
            ).fetchone()
        if row is None:
            raise KeyError(f"unknown project config snapshot: {config_snapshot_id}")
        return self._config_from_row(row)

    def list_config_snapshots(
        self,
        project_id: str,
        *,
        limit: int = 100,
    ) -> tuple[ProjectConfigSnapshot, ...]:
        with self._connection() as connection:
            rows = connection.execute(
                """
                SELECT * FROM runtime_v3_project_snapshots
                WHERE project_id = ? ORDER BY version DESC LIMIT ?
                """,
                (project_id, max(1, min(int(limit), 500))),
            ).fetchall()
        return tuple(self._config_from_row(row) for row in rows)

    def ensure_project_config(
        self,
        project_id: str,
        scope_snapshot: ScopePolicySnapshot,
        *,
        default_policy_factory: Callable[[], ProjectResourcePolicy],
        actor_id: str = "platform",
        reason: str = "project configuration initialized",
    ) -> ProjectConfigSnapshot:
        if project_id != scope_snapshot.engagement_id:
            raise ValueError("project_id must equal scope_snapshot.engagement_id")
        with self._lock, self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                latest = connection.execute(
                    """
                    SELECT * FROM runtime_v3_project_snapshots
                    WHERE project_id = ? ORDER BY version DESC LIMIT 1
                    """,
                    (project_id,),
                ).fetchone()
                current_scope_json = canonical_json(scope_snapshot)
                if latest is not None and str(latest["scope_json"]) == current_scope_json:
                    connection.commit()
                    return self._config_from_row(latest)
                if latest is None:
                    policy = default_policy_factory()
                    version = 1
                    previous = ""
                else:
                    policy = ProjectResourcePolicy.model_validate(
                        json.loads(latest["resource_policy_json"])
                    )
                    version = int(latest["version"]) + 1
                    previous = str(latest["config_snapshot_id"])
                snapshot = self._insert_config_snapshot(
                    connection,
                    project_id=project_id,
                    version=version,
                    scope_snapshot=scope_snapshot,
                    resource_policy=policy,
                    previous_config_snapshot_id=previous,
                    actor_id=actor_id,
                    reason=reason,
                )
                connection.commit()
                return snapshot
            except Exception:
                connection.rollback()
                raise

    def append_config_snapshot(
        self,
        project_id: str,
        scope_snapshot: ScopePolicySnapshot,
        resource_policy: ProjectResourcePolicy,
        *,
        actor_id: str = "operator",
        reason: str = "project configuration updated",
    ) -> ProjectConfigSnapshot:
        if project_id != scope_snapshot.engagement_id:
            raise ValueError("project_id must equal scope_snapshot.engagement_id")
        with self._lock, self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                latest = connection.execute(
                    """
                    SELECT * FROM runtime_v3_project_snapshots
                    WHERE project_id = ? ORDER BY version DESC LIMIT 1
                    """,
                    (project_id,),
                ).fetchone()
                scope_json = canonical_json(scope_snapshot)
                policy_json = canonical_json(resource_policy)
                if (
                    latest is not None
                    and str(latest["scope_json"]) == scope_json
                    and str(latest["resource_policy_json"]) == policy_json
                ):
                    connection.commit()
                    return self._config_from_row(latest)
                version = int(latest["version"]) + 1 if latest is not None else 1
                previous = str(latest["config_snapshot_id"]) if latest is not None else ""
                snapshot = self._insert_config_snapshot(
                    connection,
                    project_id=project_id,
                    version=version,
                    scope_snapshot=scope_snapshot,
                    resource_policy=resource_policy,
                    previous_config_snapshot_id=previous,
                    actor_id=actor_id,
                    reason=reason,
                )
                connection.commit()
                return snapshot
            except Exception:
                connection.rollback()
                raise

    @staticmethod
    def _insert_config_snapshot(
        connection: sqlite3.Connection,
        *,
        project_id: str,
        version: int,
        scope_snapshot: ScopePolicySnapshot,
        resource_policy: ProjectResourcePolicy,
        previous_config_snapshot_id: str,
        actor_id: str,
        reason: str,
    ) -> ProjectConfigSnapshot:
        snapshot_id = f"projcfg_{uuid4().hex}"
        created_at = utc_now()
        scope_json = canonical_json(scope_snapshot)
        policy_json = canonical_json(resource_policy)
        policy_sha = canonical_sha256(resource_policy)
        config_sha = canonical_sha256(
            {"scope": scope_snapshot, "resource_policy": resource_policy}
        )
        connection.execute(
            """
            INSERT INTO runtime_v3_project_snapshots
            (project_id, version, config_snapshot_id, engagement_id,
             scope_snapshot_id, scope_json, resource_policy_json,
             policy_sha256, config_sha256, previous_config_snapshot_id,
             created_at, actor_id, reason)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                project_id,
                version,
                snapshot_id,
                project_id,
                scope_snapshot.snapshot_id,
                scope_json,
                policy_json,
                policy_sha,
                config_sha,
                previous_config_snapshot_id,
                created_at.isoformat(),
                actor_id,
                reason[:1000],
            ),
        )
        return ProjectConfigSnapshot(
            project_id=project_id,
            engagement_id=project_id,
            config_snapshot_id=snapshot_id,
            version=version,
            scope_snapshot=scope_snapshot,
            resource_policy=resource_policy,
            policy_sha256=policy_sha,
            config_sha256=config_sha,
            previous_config_snapshot_id=previous_config_snapshot_id,
            created_at=created_at,
            actor_id=actor_id,
            reason=reason,
        )
