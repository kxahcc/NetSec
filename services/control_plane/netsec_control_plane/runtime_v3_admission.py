"""Product-level active-run admission for the local single-operator mode."""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
from threading import RLock
from typing import Any

from netsec_runtime_v3_contracts import RunStatus

from .runtime_v3_assessment_errors import AssessmentOperationError


@dataclass(frozen=True)
class AdmissionLimits:
    max_active_runs_global: int = 4
    max_active_runs_per_project: int = 2
    max_active_runs_per_session: int = 1


class AdmissionBlockedError(AssessmentOperationError):
    def __init__(
        self,
        message: str,
        *,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(
            "capacity_blocked",
            message,
            details=details,
            status_code=409,
        )


class RuntimeV3AdmissionService:
    """Count active Runtime runs without storing a second execution state."""

    _ACTIVE_STATUSES = frozenset(
        {RunStatus.RUNNING.value, RunStatus.PAUSED.value}
    )

    def __init__(
        self,
        *,
        runtime_store: Any,
        limits: AdmissionLimits | None = None,
    ) -> None:
        self.runtime_store = runtime_store
        self.limits = limits or AdmissionLimits()
        self._start_lock = RLock()

    @contextmanager
    def hold_start(self):
        """Serialize capacity check and Run creation for one local operator."""

        with self._start_lock:
            yield

    def active_runs(self) -> tuple[dict[str, str], ...]:
        active: list[dict[str, str]] = []
        for row in self.runtime_store.scan_runs():
            status = str(row.get("status") or "")
            if status not in self._ACTIVE_STATUSES:
                continue
            run_id = str(row.get("run_id") or "")
            try:
                task = self.runtime_store.task(run_id)
            except Exception:  # noqa: BLE001 - corrupt/incomplete rows stay excluded
                continue
            active.append(
                {
                    "run_id": run_id,
                    "project_id": str(task.metadata.get("project_id") or ""),
                    "work_session_id": str(
                        task.metadata.get("work_session_id") or ""
                    ),
                    "status": status,
                }
            )
        active.sort(key=lambda item: item["run_id"])
        return tuple(active)

    def snapshot(
        self,
        *,
        project_id: str = "",
        work_session_id: str = "",
    ) -> dict[str, Any]:
        active = self.active_runs()
        active_project = sum(
            1
            for item in active
            if project_id and item["project_id"] == project_id
        )
        active_session = sum(
            1
            for item in active
            if work_session_id
            and item["work_session_id"] == work_session_id
        )
        return {
            "active_global": len(active),
            "active_project": active_project,
            "active_session": active_session,
            "active_runs": active,
            "limits": {
                "max_active_runs_global": self.limits.max_active_runs_global,
                "max_active_runs_per_project": self.limits.max_active_runs_per_project,
                "max_active_runs_per_session": self.limits.max_active_runs_per_session,
            },
        }

    def ensure_can_start(
        self,
        *,
        project_id: str,
        work_session_id: str = "",
    ) -> dict[str, Any]:
        snapshot = self.snapshot(
            project_id=project_id,
            work_session_id=work_session_id,
        )
        blocked_scope = ""
        if (
            work_session_id
            and snapshot["active_session"]
            >= self.limits.max_active_runs_per_session
        ):
            blocked_scope = "session"
        elif (
            project_id
            and snapshot["active_project"]
            >= self.limits.max_active_runs_per_project
        ):
            blocked_scope = "project"
        elif (
            snapshot["active_global"]
            >= self.limits.max_active_runs_global
        ):
            blocked_scope = "global"
        if blocked_scope:
            details = {
                **snapshot,
                "blocked_scope": blocked_scope,
                "project_id": project_id,
                "work_session_id": work_session_id,
            }
            raise AdmissionBlockedError(
                "runtime capacity is full; wait for an existing run or cancel it",
                details=details,
            )
        return snapshot


__all__ = [
    "AdmissionBlockedError",
    "AdmissionLimits",
    "RuntimeV3AdmissionService",
]
