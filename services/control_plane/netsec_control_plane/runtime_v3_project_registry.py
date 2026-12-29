"""Durable Runtime V3 project authorization records.

Projects are the product-owned authorization container. This store keeps the
current authorization record and appends immutable configuration snapshots in
the same SQLite transaction whenever scope, title, risk mode, quotas, RoE notes
or objectives change.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from uuid import uuid4

from .runtime_v3_product_models import (
    ProjectConfigSnapshot,
    ProjectMemoryPolicy,
    ProjectModelPolicy,
    ProjectRecord,
    ProjectResourcePolicy,
    ProjectScopeSnapshot,
    utc_now,
)
from .runtime_v3_product_store_helpers import parse_dt
from .runtime_v3_project_config_store import ProjectConfigStoreMixin
from .runtime_v3_product_utils import canonical_json


PROJECT_RECORD_SCHEMA = """
CREATE TABLE IF NOT EXISTS runtime_v3_projects (
    project_id TEXT PRIMARY KEY,
    owner_user_id TEXT,
    scope_snapshot_id TEXT NOT NULL,
    scope_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    retired_at TEXT
);
CREATE INDEX IF NOT EXISTS ix_rv3_projects_owner
ON runtime_v3_projects(owner_user_id, created_at DESC);
"""


class ProjectRecordStoreMixin:
    """Project authorization persistence mixed into ``RuntimeV3ProductStore``."""

    _lock: object

    def _connection(self):  # pragma: no cover - supplied by composite store
        raise NotImplementedError

    @staticmethod
    def _project_from_row(row: Mapping[str, object]) -> ProjectRecord:
        scope_snapshot = ProjectScopeSnapshot.model_validate(
            json.loads(str(row["scope_json"]))
        )
        return ProjectRecord(
            project_id=str(row["project_id"]),
            title=scope_snapshot.title,
            owner_user_id=(
                str(row["owner_user_id"])
                if row["owner_user_id"] not in (None, "")
                else None
            ),
            scope_snapshot=scope_snapshot,
            created_at=parse_dt(str(row["created_at"])),
            updated_at=parse_dt(str(row["updated_at"])),
        )

    def create_project(
        self,
        project_id: str,
        scope_snapshot: ProjectScopeSnapshot,
        *,
        owner_user_id: str | None,
        resource_policy: ProjectResourcePolicy,
        assessment_focus: tuple[str, ...] = (),
        default_environment_profile: str = "",
        model_policy: ProjectModelPolicy | None = None,
        memory_policy: ProjectMemoryPolicy | None = None,
        actor_id: str = "operator",
        reason: str = "project created",
    ) -> tuple[ProjectRecord, ProjectConfigSnapshot]:
        if scope_snapshot.project_id != project_id:
            raise ValueError("project_id must equal scope_snapshot.project_id")
        now = utc_now()
        with self._lock, self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                existing = connection.execute(
                    "SELECT project_id, retired_at FROM runtime_v3_projects "
                    "WHERE project_id = ?",
                    (project_id,),
                ).fetchone()
                if existing is not None:
                    if existing["retired_at"]:
                        raise ValueError(
                            "project already exists in deleted state; choose a new project_id"
                        )
                    raise ValueError("project already exists")
                connection.execute(
                    """
                    INSERT INTO runtime_v3_projects
                    (project_id, owner_user_id,
                     scope_snapshot_id, scope_json, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        project_id,
                        owner_user_id,
                        scope_snapshot.snapshot_id,
                        canonical_json(scope_snapshot),
                        now.isoformat(),
                        now.isoformat(),
                    ),
                )
                snapshot = ProjectConfigStoreMixin._insert_config_snapshot(
                    connection,
                    project_id=project_id,
                    version=1,
                    scope_snapshot=scope_snapshot,
                    resource_policy=resource_policy,
                    assessment_focus=assessment_focus,
                    default_environment_profile=default_environment_profile,
                    model_policy=model_policy or ProjectModelPolicy(),
                    memory_policy=memory_policy or ProjectMemoryPolicy(),
                    previous_config_snapshot_id="",
                    actor_id=actor_id,
                    reason=reason,
                )
                connection.commit()
            except Exception:
                connection.rollback()
                raise
        return (
            ProjectRecord(
                project_id=project_id,
                title=scope_snapshot.title,
                owner_user_id=owner_user_id,
                scope_snapshot=scope_snapshot,
                created_at=now,
                updated_at=now,
            ),
            snapshot,
        )

    @staticmethod
    def new_scope_snapshot(
        *,
        project_id: str,
        title: str,
        allowed_roots: tuple[str, ...],
        denied_patterns: tuple[str, ...] = (),
        risk_mode: object,
        quotas: object,
        roe_notes: str = "",
        objectives: str = "",
    ) -> ProjectScopeSnapshot:
        return ProjectScopeSnapshot(
            snapshot_id=f"scope_{uuid4().hex}",
            project_id=project_id,
            title=title.strip(),
            allowed_roots=allowed_roots,
            denied_patterns=denied_patterns,
            risk_mode=risk_mode,
            quotas=quotas,
            roe_notes=roe_notes.strip(),
            objectives=objectives.strip(),
        )

    def get_project(self, project_id: str) -> ProjectRecord:
        with self._connection() as connection:
            row = connection.execute(
                "SELECT * FROM runtime_v3_projects "
                "WHERE project_id = ? AND retired_at IS NULL",
                (project_id,),
            ).fetchone()
        if row is None:
            raise KeyError(f"unknown project: {project_id}")
        return self._project_from_row(row)

    def list_projects(
        self,
        *,
        owner_user_id: str | None = None,
    ) -> tuple[ProjectRecord, ...]:
        with self._connection() as connection:
            if owner_user_id is None:
                rows = connection.execute(
                    """
                    SELECT * FROM runtime_v3_projects
                    WHERE retired_at IS NULL
                    ORDER BY created_at DESC, project_id
                    """
                ).fetchall()
            else:
                rows = connection.execute(
                    """
                    SELECT * FROM runtime_v3_projects
                    WHERE owner_user_id = ? AND retired_at IS NULL
                    ORDER BY created_at DESC, project_id
                    """,
                    (owner_user_id,),
                ).fetchall()
        return tuple(self._project_from_row(row) for row in rows)

    def retire_project(
        self,
        project_id: str,
        *,
        actor_id: str = "operator",
        reason: str = "project deleted by operator",
    ) -> None:
        now = utc_now()
        with self._lock, self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                row = connection.execute(
                    "SELECT retired_at FROM runtime_v3_projects WHERE project_id = ?",
                    (project_id,),
                ).fetchone()
                if row is None:
                    raise KeyError(f"unknown project: {project_id}")
                if row["retired_at"]:
                    connection.commit()
                    return
                connection.execute(
                    "UPDATE runtime_v3_projects SET retired_at = ?, updated_at = ? "
                    "WHERE project_id = ?",
                    (now.isoformat(), now.isoformat(), project_id),
                )
                connection.commit()
            except Exception:
                connection.rollback()
                raise

    def save_project_authorization(
        self,
        project_id: str,
        scope_snapshot: ProjectScopeSnapshot,
        *,
        assessment_focus: tuple[str, ...] | None = None,
        default_environment_profile: str | None = None,
        model_policy: ProjectModelPolicy | None = None,
        memory_policy: ProjectMemoryPolicy | None = None,
        actor_id: str = "operator",
        reason: str = "project authorization updated",
    ) -> tuple[ProjectRecord, ProjectConfigSnapshot]:
        if scope_snapshot.project_id != project_id:
            raise ValueError("project_id must equal scope_snapshot.project_id")
        now = utc_now()
        with self._lock, self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                project_row = connection.execute(
                    "SELECT * FROM runtime_v3_projects WHERE project_id = ?",
                    (project_id,),
                ).fetchone()
                if project_row is None:
                    raise KeyError(f"unknown project: {project_id}")
                latest = connection.execute(
                    """
                    SELECT * FROM runtime_v3_project_snapshots
                    WHERE project_id = ? ORDER BY version DESC LIMIT 1
                    """,
                    (project_id,),
                ).fetchone()
                if latest is None:
                    raise ValueError("project has no initialized configuration")
                resource_policy = ProjectResourcePolicy.model_validate(
                    json.loads(str(latest["resource_policy_json"]))
                )
                current_focus = ProjectConfigStoreMixin._focus_from_row(latest)
                effective_focus = (
                    tuple(sorted(set(assessment_focus)))
                    if assessment_focus is not None
                    else current_focus
                )
                current_default_environment = (
                    str(latest["default_environment_profile"] or "")
                    if "default_environment_profile" in latest.keys()
                    else ""
                )
                effective_default_environment = (
                    str(default_environment_profile or "").strip()
                    if default_environment_profile is not None
                    else current_default_environment
                )
                current_model_policy = ProjectConfigStoreMixin._model_policy_from_row(
                    latest
                )
                effective_model_policy = (
                    model_policy
                    if model_policy is not None
                    else current_model_policy
                )
                current_memory_policy = ProjectConfigStoreMixin._memory_policy_from_row(
                    latest
                )
                effective_memory_policy = (
                    memory_policy
                    if memory_policy is not None
                    else current_memory_policy
                )
                focus_json = canonical_json(effective_focus)
                scope_json = canonical_json(scope_snapshot)
                connection.execute(
                    """
                    UPDATE runtime_v3_projects
                    SET scope_snapshot_id = ?, scope_json = ?,
                        updated_at = ?
                    WHERE project_id = ?
                    """,
                    (
                        scope_snapshot.snapshot_id,
                        scope_json,
                        now.isoformat(),
                        project_id,
                    ),
                )
                if (
                    str(latest["scope_json"]) == scope_json
                    and str(latest["assessment_focus_json"]) == focus_json
                    and current_default_environment
                    == effective_default_environment
                    and canonical_json(current_model_policy)
                    == canonical_json(effective_model_policy)
                    and canonical_json(current_memory_policy)
                    == canonical_json(effective_memory_policy)
                ):
                    snapshot = ProjectConfigStoreMixin._config_from_row(latest)
                else:
                    snapshot = ProjectConfigStoreMixin._insert_config_snapshot(
                        connection,
                        project_id=project_id,
                        version=int(latest["version"]) + 1,
                        scope_snapshot=scope_snapshot,
                        resource_policy=resource_policy,
                        assessment_focus=effective_focus,
                        default_environment_profile=effective_default_environment,
                        model_policy=effective_model_policy,
                        memory_policy=effective_memory_policy,
                        previous_config_snapshot_id=str(
                            latest["config_snapshot_id"]
                        ),
                        actor_id=actor_id,
                        reason=reason,
                    )
                connection.commit()
            except Exception:
                connection.rollback()
                raise
        return (
            ProjectRecord(
                project_id=project_id,
                title=scope_snapshot.title,
                owner_user_id=(
                    str(project_row["owner_user_id"])
                    if project_row["owner_user_id"] not in (None, "")
                    else None
                ),
                scope_snapshot=scope_snapshot,
                created_at=parse_dt(str(project_row["created_at"])),
                updated_at=now,
            ),
            snapshot,
        )


