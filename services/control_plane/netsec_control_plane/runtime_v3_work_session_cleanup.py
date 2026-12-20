"""Transactional cleanup for a WorkSession that never acquired a Run."""

from __future__ import annotations


class WorkSessionCleanupMixin:
    _lock: object

    def _connection(self):  # pragma: no cover - supplied by composite store
        raise NotImplementedError

    def discard_empty_work_session(self, work_session_id: str) -> bool:
        """Remove a product-only session that never acquired a Run link."""

        with self._lock, self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                row = connection.execute(
                    "SELECT work_session_id FROM runtime_v3_work_sessions "
                    "WHERE work_session_id = ?",
                    (work_session_id,),
                ).fetchone()
                if row is None:
                    connection.commit()
                    return False
                linked = connection.execute(
                    "SELECT 1 FROM runtime_v3_work_session_runs "
                    "WHERE work_session_id = ? LIMIT 1",
                    (work_session_id,),
                ).fetchone()
                if linked is not None:
                    connection.rollback()
                    raise ValueError(
                        "cannot discard a work session that already has a run"
                    )
                connection.execute(
                    "DELETE FROM runtime_v3_work_session_versions "
                    "WHERE work_session_id = ?",
                    (work_session_id,),
                )
                connection.execute(
                    "DELETE FROM runtime_v3_work_sessions "
                    "WHERE work_session_id = ?",
                    (work_session_id,),
                )
                connection.commit()
                return True
            except Exception:
                connection.rollback()
                raise
