"""Immutable project configuration snapshot persistence."""

from __future__ import annotations

import json
from typing import Any, Callable, Mapping

from .runtime_v3_project_config_codec import (
    insert_project_config_snapshot,
    memory_policy_from_row,
    model_policy_from_row,
    project_config_from_row,
)
from .runtime_v3_product_models import (
    ProjectConfigSnapshot,
    ProjectMemoryPolicy,
    ProjectModelPolicy,
    ProjectResourcePolicy,
    ProjectScopeSnapshot,
)
from .runtime_v3_product_store_helpers import json_load
from .runtime_v3_product_utils import canonical_json


PROJECT_CONFIG_SCHEMA = """
CREATE TABLE IF NOT EXISTS runtime_v3_project_snapshots (
    project_id TEXT NOT NULL,
    version INTEGER NOT NULL,
    config_snapshot_id TEXT NOT NULL UNIQUE,
    scope_snapshot_id TEXT NOT NULL,
    scope_json TEXT NOT NULL,
    resource_policy_json TEXT NOT NULL,
    assessment_focus_json TEXT NOT NULL DEFAULT '[]',
    default_environment_profile TEXT NOT NULL DEFAULT '',
    model_policy_json TEXT NOT NULL DEFAULT '{}',
    memory_policy_json TEXT NOT NULL DEFAULT '{}',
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

    _config_from_row = staticmethod(project_config_from_row)
    _memory_policy_from_row = staticmethod(memory_policy_from_row)
    _model_policy_from_row = staticmethod(model_policy_from_row)
    _insert_config_snapshot = staticmethod(insert_project_config_snapshot)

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
        scope_snapshot: ProjectScopeSnapshot,
        *,
        default_policy_factory: Callable[[], ProjectResourcePolicy],
        actor_id: str = "platform",
        reason: str = "project configuration initialized",
    ) -> ProjectConfigSnapshot:
        if project_id != scope_snapshot.project_id:
            raise ValueError("project_id must equal scope_snapshot.project_id")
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
                    assessment_focus: tuple[str, ...] = ()
                    model_policy = ProjectModelPolicy()
                    memory_policy = ProjectMemoryPolicy()
                    version = 1
                    previous = ""
                else:
                    policy = ProjectResourcePolicy.model_validate(
                        json.loads(latest["resource_policy_json"])
                    )
                    assessment_focus = ProjectConfigStoreMixin._focus_from_row(
                        latest
                    )
                    model_policy = ProjectConfigStoreMixin._model_policy_from_row(
                        latest
                    )
                    memory_policy = ProjectConfigStoreMixin._memory_policy_from_row(
                        latest
                    )
                    version = int(latest["version"]) + 1
                    previous = str(latest["config_snapshot_id"])
                snapshot = self._insert_config_snapshot(
                    connection,
                    project_id=project_id,
                    version=version,
                    scope_snapshot=scope_snapshot,
                    resource_policy=policy,
                    assessment_focus=assessment_focus,
                    default_environment_profile="",
                    model_policy=model_policy,
                    memory_policy=memory_policy,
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
        scope_snapshot: ProjectScopeSnapshot,
        resource_policy: ProjectResourcePolicy,
        *,
        assessment_focus: tuple[str, ...] | None = None,
        default_environment_profile: str | None = None,
        model_policy: ProjectModelPolicy | None = None,
        memory_policy: ProjectMemoryPolicy | None = None,
        actor_id: str = "operator",
        reason: str = "project configuration updated",
    ) -> ProjectConfigSnapshot:
        if project_id != scope_snapshot.project_id:
            raise ValueError("project_id must equal scope_snapshot.project_id")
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
                current_focus = (
                    self._focus_from_row(latest)
                    if latest is not None
                    else ()
                )
                effective_focus = (
                    tuple(sorted(set(assessment_focus)))
                    if assessment_focus is not None
                    else current_focus
                )
                current_default_environment = (
                    str(latest["default_environment_profile"] or "")
                    if latest is not None
                    and "default_environment_profile" in latest.keys()
                    else ""
                )
                effective_default_environment = (
                    str(default_environment_profile or "").strip()
                    if default_environment_profile is not None
                    else current_default_environment
                )
                current_model_policy = (
                    self._model_policy_from_row(latest)
                    if latest is not None
                    else ProjectModelPolicy()
                )
                effective_model_policy = (
                    model_policy
                    if model_policy is not None
                    else current_model_policy
                )
                current_memory_policy = (
                    self._memory_policy_from_row(latest)
                    if latest is not None
                    else ProjectMemoryPolicy()
                )
                effective_memory_policy = (
                    memory_policy
                    if memory_policy is not None
                    else current_memory_policy
                )
                focus_json = canonical_json(effective_focus)
                model_policy_json = canonical_json(effective_model_policy)
                memory_policy_json = canonical_json(effective_memory_policy)
                if (
                    latest is not None
                    and str(latest["scope_json"]) == scope_json
                    and str(latest["resource_policy_json"]) == policy_json
                    and str(latest["assessment_focus_json"]) == focus_json
                    and current_default_environment
                    == effective_default_environment
                    and canonical_json(current_model_policy)
                    == model_policy_json
                    and canonical_json(current_memory_policy)
                    == memory_policy_json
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
                    assessment_focus=effective_focus,
                    default_environment_profile=effective_default_environment,
                    model_policy=effective_model_policy,
                    memory_policy=effective_memory_policy,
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
    def _focus_from_row(row: Mapping[str, Any]) -> tuple[str, ...]:
        raw = (
            str(row["assessment_focus_json"] or "[]")
            if "assessment_focus_json" in row.keys()
            else "[]"
        )
        return tuple(sorted({str(item) for item in (json_load(raw, []) or ())}))

