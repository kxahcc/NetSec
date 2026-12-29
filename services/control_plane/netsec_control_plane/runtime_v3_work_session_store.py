"""WorkSession persistence, immutable versions and rebuildable run links."""

from __future__ import annotations

from typing import Any
from uuid import uuid4

from .runtime_v3_product_models import (
    WorkSessionCreateRequest,
    WorkSessionKind,
    WorkSessionRecord,
    WorkSessionRunLink,
    WorkSessionStatus,
    WorkSessionUpdateRequest,
    WorkSessionVersion,
    utc_now,
)
from .runtime_v3_product_store_helpers import parse_dt
from .runtime_v3_product_utils import canonical_json
from .runtime_v3_work_session_codec import (
    insert_work_session_version,
    link_from_row,
    session_from_row,
    version_from_row,
)


WORK_SESSION_SCHEMA = """
CREATE TABLE IF NOT EXISTS runtime_v3_work_sessions (
    work_session_id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL DEFAULT '',
    kind TEXT NOT NULL,
    title TEXT NOT NULL,
    status TEXT NOT NULL,
    current_version INTEGER NOT NULL,
    objective TEXT NOT NULL DEFAULT '',
    delivery_contract_json TEXT NOT NULL DEFAULT 'null',
    metadata_json TEXT NOT NULL DEFAULT '{}',
    execution_defaults_json TEXT NOT NULL DEFAULT '{}',
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_rv3_work_sessions_project
ON runtime_v3_work_sessions(project_id, kind, updated_at DESC);

CREATE TABLE IF NOT EXISTS runtime_v3_work_session_versions (
    work_session_id TEXT NOT NULL,
    version INTEGER NOT NULL,
    title TEXT NOT NULL,
    objective TEXT NOT NULL DEFAULT '',
    delivery_contract_json TEXT NOT NULL DEFAULT 'null',
    metadata_json TEXT NOT NULL DEFAULT '{}',
    execution_defaults_json TEXT NOT NULL DEFAULT '{}',
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    config_snapshot_id TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (work_session_id, version),
    FOREIGN KEY (work_session_id)
        REFERENCES runtime_v3_work_sessions(work_session_id)
);

CREATE TABLE IF NOT EXISTS runtime_v3_work_session_runs (
    work_session_id TEXT NOT NULL,
    run_id TEXT NOT NULL UNIQUE,
    project_id TEXT NOT NULL,
    source_kind TEXT NOT NULL,
    work_session_version INTEGER NOT NULL,
    config_snapshot_id TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    PRIMARY KEY (work_session_id, run_id)
);
CREATE INDEX IF NOT EXISTS ix_rv3_work_session_runs_project
ON runtime_v3_work_session_runs(project_id, created_at DESC);
"""


class WorkSessionStoreMixin:
    _lock: Any

    def _connection(self):  # pragma: no cover - provided by composite store
        raise NotImplementedError

    _session_from_row = staticmethod(session_from_row)
    _version_from_row = staticmethod(version_from_row)
    _link_from_row = staticmethod(link_from_row)
    _insert_work_session_version = staticmethod(insert_work_session_version)

    def create_work_session(
        self,
        request: WorkSessionCreateRequest,
        *,
        config_snapshot_id: str = "",
    ) -> WorkSessionRecord:
        session_id = f"ws_{uuid4().hex}"
        now = utc_now()
        record = WorkSessionRecord(
            work_session_id=session_id,
            project_id=request.project_id,
            kind=request.kind,
            title=request.title.strip(),
            status=WorkSessionStatus.OPEN,
            current_version=1,
            objective=request.objective.strip(),
            delivery_contract=request.delivery_contract,
            metadata=dict(request.metadata),
            execution_defaults=request.execution_defaults,
            created_by=request.created_by,
            created_at=now,
            updated_at=now,
        )
        version = WorkSessionVersion(
            version=1,
            title=record.title,
            objective=record.objective,
            delivery_contract=record.delivery_contract,
            metadata=record.metadata,
            execution_defaults=record.execution_defaults,
            created_by=request.created_by,
            created_at=now,
            config_snapshot_id=config_snapshot_id,
        )
        with self._lock, self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                connection.execute(
                    """
                    INSERT INTO runtime_v3_work_sessions
                    (work_session_id, project_id, kind, title, status,
                     current_version, objective, delivery_contract_json,
                     metadata_json, execution_defaults_json, created_by, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        record.work_session_id,
                        record.project_id,
                        record.kind.value,
                        record.title,
                        record.status.value,
                        record.current_version,
                        record.objective,
                        canonical_json(record.delivery_contract),
                        canonical_json(record.metadata),
                        canonical_json(record.execution_defaults),
                        record.created_by,
                        record.created_at.isoformat(),
                        record.updated_at.isoformat(),
                    ),
                )
                self._insert_work_session_version(
                    connection, record.work_session_id, version
                )
                connection.commit()
                return record
            except Exception:
                connection.rollback()
                raise

    def get_work_session(self, work_session_id: str) -> WorkSessionRecord:
        with self._connection() as connection:
            row = connection.execute(
                "SELECT * FROM runtime_v3_work_sessions WHERE work_session_id = ?",
                (work_session_id,),
            ).fetchone()
        if row is None:
            raise KeyError(f"unknown work session: {work_session_id}")
        return self._session_from_row(row)

    def get_work_session_versions(
        self,
        work_session_id: str,
    ) -> tuple[WorkSessionVersion, ...]:
        with self._connection() as connection:
            rows = connection.execute(
                """
                SELECT * FROM runtime_v3_work_session_versions
                WHERE work_session_id = ? ORDER BY version ASC
                """,
                (work_session_id,),
            ).fetchall()
        return tuple(self._version_from_row(row) for row in rows)

    def list_work_sessions(
        self,
        *,
        project_id: str | None = None,
        kind: WorkSessionKind | None = None,
        include_archived: bool = False,
    ) -> tuple[WorkSessionRecord, ...]:
        clauses: list[str] = []
        params: list[Any] = []
        if not include_archived:
            clauses.append("status != ?")
            params.append("archived")
        if project_id is not None:
            clauses.append("project_id = ?")
            params.append(project_id)
        if kind is not None:
            clauses.append("kind = ?")
            params.append(kind.value)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._connection() as connection:
            rows = connection.execute(
                f"SELECT * FROM runtime_v3_work_sessions {where} "
                "ORDER BY updated_at DESC, work_session_id ASC",
                tuple(params),
            ).fetchall()
        return tuple(self._session_from_row(row) for row in rows)

    def archive_work_session(
        self,
        work_session_id: str,
        *,
        actor_id: str = "operator",
        reason: str = "deleted by operator",
    ) -> WorkSessionRecord:
        current = self.get_work_session(work_session_id)
        if current.status.value == "archived":
            return current
        now = utc_now()
        version_number = current.current_version + 1
        metadata = {
            **dict(current.metadata),
            "archived_at": now.isoformat(),
            "archived_by": str(actor_id or "operator"),
            "archive_reason": str(reason or "deleted by operator")[:1000],
        }
        updated = current.model_copy(
            update={
                "status": WorkSessionStatus.ARCHIVED,
                "metadata": metadata,
                "current_version": version_number,
                "updated_at": now,
            }
        )
        version = WorkSessionVersion(
            version=version_number,
            title=current.title,
            objective=current.objective,
            delivery_contract=current.delivery_contract,
            metadata=metadata,
            execution_defaults=current.execution_defaults,
            created_by=str(actor_id or "operator"),
            created_at=now,
        )
        with self._lock, self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                connection.execute(
                    """
                    UPDATE runtime_v3_work_sessions
                    SET status = ?, metadata_json = ?, current_version = ?,
                        updated_at = ?
                    WHERE work_session_id = ?
                    """,
                    (
                        WorkSessionStatus.ARCHIVED.value,
                        canonical_json(metadata),
                        version_number,
                        now.isoformat(),
                        work_session_id,
                    ),
                )
                self._insert_work_session_version(
                    connection, work_session_id, version
                )
                connection.commit()
                return updated
            except Exception:
                connection.rollback()
                raise

    def update_work_session(
        self,
        work_session_id: str,
        request: WorkSessionUpdateRequest,
        *,
        config_snapshot_id: str = "",
    ) -> WorkSessionRecord:
        current = self.get_work_session(work_session_id)
        title = (
            request.title.strip()
            if request.title is not None
            else current.title
        )
        objective = (
            request.objective.strip()
            if request.objective is not None
            else current.objective
        )
        contract = (
            request.delivery_contract
            if request.delivery_contract is not None
            else current.delivery_contract
        )
        metadata = (
            dict(request.metadata)
            if request.metadata is not None
            else dict(current.metadata)
        )
        execution_defaults = (
            request.execution_defaults
            if request.execution_defaults is not None
            else current.execution_defaults
        )
        if current.kind is WorkSessionKind.PROFESSIONAL_TASK:
            if not objective:
                raise ValueError("professional_task requires an objective")
            if contract is None:
                raise ValueError("professional_task requires a delivery_contract")
        elif contract is not None:
            raise ValueError("agent_chat cannot own a delivery_contract")
        version_number = current.current_version + 1
        now = utc_now()
        updated = current.model_copy(
            update={
                "title": title,
                "objective": objective,
                "delivery_contract": contract,
                "metadata": metadata,
                "execution_defaults": execution_defaults,
                "current_version": version_number,
                "updated_at": now,
            }
        )
        version = WorkSessionVersion(
            version=version_number,
            title=title,
            objective=objective,
            delivery_contract=contract,
            metadata=metadata,
            execution_defaults=execution_defaults,
            created_by=request.actor_id,
            created_at=now,
            config_snapshot_id=config_snapshot_id,
        )
        with self._lock, self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                connection.execute(
                    """
                    UPDATE runtime_v3_work_sessions
                    SET title = ?, objective = ?, delivery_contract_json = ?,
                        metadata_json = ?, execution_defaults_json = ?,
                        current_version = ?, updated_at = ?
                    WHERE work_session_id = ?
                    """,
                    (
                        title,
                        objective,
                        canonical_json(contract),
                        canonical_json(metadata),
                        canonical_json(execution_defaults),
                        version_number,
                        now.isoformat(),
                        work_session_id,
                    ),
                )
                self._insert_work_session_version(
                    connection, work_session_id, version
                )
                connection.commit()
                return updated
            except Exception:
                connection.rollback()
                raise

    def bind_work_session_project(
        self,
        work_session_id: str,
        project_id: str,
        *,
        config_snapshot_id: str = "",
        actor_id: str = "operator",
    ) -> WorkSessionRecord:
        current = self.get_work_session(work_session_id)
        if current.project_id and current.project_id != project_id:
            raise ValueError(
                "work session is already bound to a different project"
            )
        if current.project_id == project_id:
            return current
        if current.kind is WorkSessionKind.PROFESSIONAL_TASK:
            raise ValueError("professional_task must be created inside its project")
        now = utc_now()
        version_number = current.current_version + 1
        updated = current.model_copy(
            update={
                "project_id": project_id,
                "current_version": version_number,
                "updated_at": now,
            }
        )
        version = WorkSessionVersion(
            version=version_number,
            title=current.title,
            objective=current.objective,
            delivery_contract=current.delivery_contract,
            metadata=dict(current.metadata),
            created_by=actor_id,
            created_at=now,
            config_snapshot_id=config_snapshot_id,
        )
        with self._lock, self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                connection.execute(
                    """
                    UPDATE runtime_v3_work_sessions
                    SET project_id = ?, current_version = ?, updated_at = ?
                    WHERE work_session_id = ?
                    """,
                    (
                        project_id,
                        version_number,
                        now.isoformat(),
                        work_session_id,
                    ),
                )
                self._insert_work_session_version(
                    connection,
                    work_session_id,
                    version,
                )
                connection.commit()
                return updated
            except Exception:
                connection.rollback()
                raise

    def link_run(self, link: WorkSessionRunLink) -> WorkSessionRunLink:
        with self._lock, self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                existing = connection.execute(
                    "SELECT * FROM runtime_v3_work_session_runs WHERE run_id = ?",
                    (link.run_id,),
                ).fetchone()
                if existing is not None:
                    existing_link = self._link_from_row(existing)
                    if existing_link.model_dump(
                        exclude={"created_at"}
                    ) != link.model_dump(exclude={"created_at"}):
                        raise ValueError(
                            f"run {link.run_id} is already bound to a different work session"
                        )
                    connection.commit()
                    return existing_link
                connection.execute(
                    """
                    INSERT INTO runtime_v3_work_session_runs
                    (work_session_id, run_id, project_id, source_kind,
                     work_session_version, config_snapshot_id, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        link.work_session_id,
                        link.run_id,
                        link.project_id,
                        link.source_kind,
                        link.work_session_version,
                        link.config_snapshot_id,
                        link.created_at.isoformat(),
                    ),
                )
                connection.commit()
                return link
            except Exception:
                connection.rollback()
                raise

    def get_run_link(self, run_id: str) -> WorkSessionRunLink | None:
        with self._connection() as connection:
            row = connection.execute(
                "SELECT * FROM runtime_v3_work_session_runs WHERE run_id = ?",
                (run_id,),
            ).fetchone()
        return self._link_from_row(row) if row is not None else None

    def list_session_run_links(
        self,
        work_session_id: str,
    ) -> tuple[WorkSessionRunLink, ...]:
        with self._connection() as connection:
            rows = connection.execute(
                """
                SELECT * FROM runtime_v3_work_session_runs
                WHERE work_session_id = ? ORDER BY created_at ASC
                """,
                (work_session_id,),
            ).fetchall()
        return tuple(self._link_from_row(row) for row in rows)

    def list_project_run_links(
        self,
        project_id: str,
    ) -> tuple[WorkSessionRunLink, ...]:
        with self._connection() as connection:
            rows = connection.execute(
                """
                SELECT * FROM runtime_v3_work_session_runs
                WHERE project_id = ? ORDER BY created_at DESC
                """,
                (project_id,),
            ).fetchall()
        return tuple(self._link_from_row(row) for row in rows)

    def sync_run_links(self, runtime_store: Any) -> int:
        """Rebuild the run-link index from authoritative TaskSpec metadata."""

        links: list[WorkSessionRunLink] = []
        for row in runtime_store.scan_runs():
            task = runtime_store.task(str(row["run_id"]))
            project_id = str(task.metadata.get("project_id") or "")
            session_id = str(task.metadata.get("work_session_id") or "")
            if not project_id or not session_id:
                continue
            links.append(
                WorkSessionRunLink(
                    work_session_id=session_id,
                    run_id=str(row["run_id"]),
                    project_id=project_id,
                    source_kind=str(task.metadata.get("source_kind") or "run"),
                    work_session_version=max(
                        1, int(task.metadata.get("work_session_version") or 1)
                    ),
                    config_snapshot_id=str(
                        task.metadata.get("config_snapshot_id") or ""
                    ),
                    created_at=parse_dt(str(row["created_at"])),
                )
            )
        with self._lock, self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                connection.execute("DELETE FROM runtime_v3_work_session_runs")
                for link in links:
                    connection.execute(
                        """
                        INSERT INTO runtime_v3_work_session_runs
                        (work_session_id, run_id, project_id, source_kind,
                         work_session_version, config_snapshot_id, created_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            link.work_session_id,
                            link.run_id,
                            link.project_id,
                            link.source_kind,
                            link.work_session_version,
                            link.config_snapshot_id,
                            link.created_at.isoformat(),
                        ),
                    )
                connection.commit()
                return len(links)
            except Exception:
                connection.rollback()
                raise
