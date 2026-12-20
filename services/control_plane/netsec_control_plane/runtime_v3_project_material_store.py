"""SQLite metadata mixin for project materials."""

from __future__ import annotations

import json
from collections.abc import Mapping
from datetime import datetime, timezone

from .runtime_v3_project_material_models import (
    ProjectMaterialRecord,
    ProjectMaterialStatus,
)
from .runtime_v3_product_utils import canonical_json


PROJECT_MATERIAL_SCHEMA = """
CREATE TABLE IF NOT EXISTS runtime_v3_project_materials (
    project_id TEXT NOT NULL,
    material_id TEXT NOT NULL,
    status TEXT NOT NULL,
    kind TEXT NOT NULL,
    name TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    record_json TEXT NOT NULL,
    PRIMARY KEY (project_id, material_id)
);
CREATE INDEX IF NOT EXISTS ix_rv3_project_materials_project
ON runtime_v3_project_materials(project_id, status, created_at DESC);
"""


class ProjectMaterialStoreMixin:
    """Persist immutable project-material metadata in the product database."""

    _lock: object

    def _connection(self):  # pragma: no cover - supplied by composite store
        raise NotImplementedError

    def create_project_material(self, record: ProjectMaterialRecord) -> ProjectMaterialRecord:
        payload = record.model_dump(mode="json")
        with self._lock, self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                connection.execute(
                    """
                    INSERT INTO runtime_v3_project_materials
                    (project_id, material_id, status, kind, name,
                     created_at, updated_at, record_json)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        record.project_id,
                        record.material_id,
                        record.status.value,
                        record.kind.value,
                        record.name,
                        record.created_at.isoformat(),
                        record.updated_at.isoformat(),
                        canonical_json(payload),
                    ),
                )
                connection.commit()
            except Exception:
                connection.rollback()
                raise
        return record

    def list_project_materials(
        self,
        project_id: str,
        *,
        include_archived: bool = False,
    ) -> tuple[ProjectMaterialRecord, ...]:
        sql = "SELECT record_json FROM runtime_v3_project_materials WHERE project_id = ?"
        params: list[object] = [project_id]
        if not include_archived:
            sql += " AND status <> ?"
            params.append(ProjectMaterialStatus.ARCHIVED.value)
        sql += " ORDER BY created_at DESC, material_id DESC"
        with self._connection() as connection:
            rows = connection.execute(sql, tuple(params)).fetchall()
        return tuple(
            ProjectMaterialRecord.model_validate(json.loads(str(row["record_json"])))
            for row in rows
        )

    def get_project_material(
        self,
        project_id: str,
        material_id: str,
    ) -> ProjectMaterialRecord:
        with self._connection() as connection:
            row = connection.execute(
                """
                SELECT record_json FROM runtime_v3_project_materials
                WHERE project_id = ? AND material_id = ?
                """,
                (project_id, material_id),
            ).fetchone()
        if row is None:
            raise KeyError(material_id)
        return ProjectMaterialRecord.model_validate(json.loads(str(row["record_json"])))

    def update_project_material(
        self,
        record: ProjectMaterialRecord,
        *,
        status: ProjectMaterialStatus | None = None,
        error: str | None = None,
    ) -> ProjectMaterialRecord:
        updated = record.model_copy(
            update={
                "status": status or record.status,
                "error": record.error if error is None else str(error)[:1200],
                "updated_at": datetime.now(timezone.utc),
            }
        )
        with self._lock, self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                connection.execute(
                    """
                    UPDATE runtime_v3_project_materials
                    SET status = ?, updated_at = ?, record_json = ?
                    WHERE project_id = ? AND material_id = ?
                    """,
                    (
                        updated.status.value,
                        updated.updated_at.isoformat(),
                        canonical_json(updated.model_dump(mode="json")),
                        updated.project_id,
                        updated.material_id,
                    ),
                )
                connection.commit()
            except Exception:
                connection.rollback()
                raise
        return updated

    def archive_project_material(
        self,
        project_id: str,
        material_id: str,
        *,
        actor_id: str = "operator",
        reason: str = "project material archived",
    ) -> ProjectMaterialRecord:
        current = self.get_project_material(project_id, material_id)
        now = datetime.now(timezone.utc)
        metadata = dict(current.metadata)
        metadata["archive_actor"] = str(actor_id or "operator")[:160]
        metadata["archive_reason"] = str(reason or "")[:600]
        archived = current.model_copy(
            update={
                "status": ProjectMaterialStatus.ARCHIVED,
                "updated_at": now,
                "archived_at": now,
                "metadata": metadata,
            }
        )
        with self._lock, self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                connection.execute(
                    """
                    UPDATE runtime_v3_project_materials
                    SET status = ?, updated_at = ?, record_json = ?
                    WHERE project_id = ? AND material_id = ?
                    """,
                    (
                        archived.status.value,
                        archived.updated_at.isoformat(),
                        canonical_json(archived.model_dump(mode="json")),
                        project_id,
                        material_id,
                    ),
                )
                connection.commit()
            except Exception:
                connection.rollback()
                raise
        return archived

    def project_material_bytes(self, project_id: str) -> int:
        with self._connection() as connection:
            row = connection.execute(
                """
                SELECT COALESCE(SUM(CAST(json_extract(record_json, '$.size_bytes') AS INTEGER)), 0) AS total
                FROM runtime_v3_project_materials
                WHERE project_id = ? AND status <> ?
                """,
                (project_id, ProjectMaterialStatus.ARCHIVED.value),
            ).fetchone()
        return int(row["total"] or 0) if row is not None else 0

    def material_metadata(self, record: ProjectMaterialRecord) -> Mapping[str, object]:
        return dict(record.metadata)


__all__ = ["PROJECT_MATERIAL_SCHEMA", "ProjectMaterialStoreMixin"]
