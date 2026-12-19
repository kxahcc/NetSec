"""Hydrate WorkSession list/detail responses with real latest-Run provenance."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from .runtime_v3_product_models import ProjectRunBrief, WorkSessionRecord
from .runtime_v3_project_read_model import build_project_run_briefs


def _run_sort_key(run: ProjectRunBrief) -> tuple[datetime, str]:
    return (
        run.updated_at or run.created_at or datetime.min.replace(tzinfo=timezone.utc),
        run.run_id,
    )


def attach_latest_run(
    session: WorkSessionRecord,
    runs: tuple[ProjectRunBrief, ...],
) -> WorkSessionRecord:
    if not runs:
        return session
    latest = max(runs, key=_run_sort_key)
    return session.model_copy(
        update={
            "last_run_id": latest.run_id,
            "last_run_status": latest.status,
            "last_run_at": latest.updated_at or latest.created_at,
        }
    )


def hydrate_work_sessions(
    sessions: tuple[WorkSessionRecord, ...],
    *,
    runtime_store: Any,
    product_store: Any,
) -> tuple[WorkSessionRecord, ...]:
    runs_by_project: dict[str, tuple[ProjectRunBrief, ...]] = {}
    for project_id in sorted({session.project_id for session in sessions if session.project_id}):
        runs_by_project[project_id] = build_project_run_briefs(
            project_id,
            runtime_store=runtime_store,
            product_store=product_store,
        )
    hydrated: list[WorkSessionRecord] = []
    for session in sessions:
        runs = tuple(
            run
            for run in runs_by_project.get(session.project_id, ())
            if run.work_session_id == session.work_session_id
        )
        hydrated.append(attach_latest_run(session, runs))
    return tuple(hydrated)
