"""Audit-preserving deletion for Runtime V3 projects and WorkSessions."""

from __future__ import annotations

from typing import Any

from .runtime_v3_project_runtime_views import _project_runs


_ACTIVE_RUN_STATUSES = ("planned", "running", "paused")


class RuntimeV3CollectionDeletionMixin:
    """Archive product collections without deleting execution audit history."""

    def delete_project(
        self,
        project_id: str,
        *,
        actor_id: str = "operator",
        reason: str = "deleted by operator",
    ) -> None:
        self.ensure_project(project_id)
        active_runs = [
            run_id
            for run_id, _task, row in _project_runs(project_id, self.runtime_store)
            if str(row.get("status") or "") in _ACTIVE_RUN_STATUSES
        ]
        if active_runs:
            raise ValueError(
                "project has active runs; cancel them before deleting the project"
            )
        for session in self.product_store.list_work_sessions(project_id=project_id):
            self.product_store.archive_work_session(
                session.work_session_id,
                actor_id=actor_id,
                reason=reason,
            )
        self.product_store.retire_project(
            project_id,
            actor_id=actor_id,
            reason=reason,
        )

    def delete_work_session(
        self,
        work_session_id: str,
        *,
        actor_id: str = "operator",
        reason: str = "deleted by operator",
    ) -> Any:
        current = self.product_store.get_work_session(work_session_id)
        if current.status.value == "archived":
            return current
        for row in self.runtime_store.runs_by_statuses(_ACTIVE_RUN_STATUSES):
            run_id = str(row.get("run_id") or "")
            try:
                task = self.runtime_store.task(run_id)
            except (KeyError, ValueError):
                continue
            if str(task.metadata.get("work_session_id") or "") == work_session_id:
                raise ValueError(
                    "work session has active runs; cancel them before deleting the session"
                )
        return self.product_store.archive_work_session(
            work_session_id,
            actor_id=actor_id,
            reason=reason,
        )


__all__ = ["RuntimeV3CollectionDeletionMixin"]
