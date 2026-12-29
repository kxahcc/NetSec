"""Run task briefs and AgentInstance tree projection for R2 projects."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Mapping

from netsec_runtime_v3_contracts import (
    RunViewModel,
    TaskSpec,
)

from agent.runtime import RuntimeV3ViewModelProjector

from .runtime_v3_product_models import (
    ProjectRunBrief,
)
from .runtime_v3_product_store import RuntimeV3ProductStore


def _as_datetime(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _task_project_id(task: TaskSpec) -> str:
    return str(task.metadata.get("project_id") or "")


def run_execution_owner(runtime_store: Any, run_id: str) -> str:
    try:
        task = runtime_store.task(run_id)
    except (KeyError, ValueError):
        return ""
    return str(task.metadata.get("execution_owner") or "")


def _project_runs(
    project_id: str,
    runtime_store: Any,
) -> tuple[tuple[str, TaskSpec, dict[str, Any]], ...]:
    selected: list[tuple[str, TaskSpec, dict[str, Any]]] = []
    for row in runtime_store.scan_runs():
        run_id = str(row["run_id"])
        task = runtime_store.task(run_id)
        if _task_project_id(task) == project_id:
            selected.append((run_id, task, dict(row)))
    return tuple(selected)


def project_runs_by_project(
    runtime_store: Any,
) -> dict[str, tuple[tuple[str, TaskSpec, dict[str, Any]], ...]]:
    """Group every Run by project in one store scan for list projections."""

    grouped: dict[str, list[tuple[str, TaskSpec, dict[str, Any]]]] = {}
    for row in runtime_store.scan_runs():
        run_id = str(row["run_id"])
        try:
            task = runtime_store.task(run_id)
        except (KeyError, ValueError):
            continue
        project_id = _task_project_id(task)
        if project_id:
            grouped.setdefault(project_id, []).append((run_id, task, dict(row)))
    return {project_id: tuple(items) for project_id, items in grouped.items()}


def _work_session_metadata(
    task: TaskSpec,
    product_store: RuntimeV3ProductStore,
) -> tuple[str, str, int, str, str]:
    session_id = str(task.metadata.get("work_session_id") or "")
    kind = str(task.metadata.get("source_kind") or "")
    version = int(task.metadata.get("work_session_version") or 0)
    title = str(task.metadata.get("title") or "")
    if session_id:
        try:
            session = product_store.get_work_session(session_id)
        except KeyError:
            session = None
        if session is not None:
            kind = session.kind.value
            version = version or session.current_version
            title = title or session.title
    return session_id, kind, version, title, str(task.metadata.get("title") or "")


def _run_brief(
    *,
    project_id: str,
    run_id: str,
    task: TaskSpec,
    run_row: Mapping[str, Any],
    view: RunViewModel,
    product_store: RuntimeV3ProductStore,
) -> ProjectRunBrief:
    summary = view.summary
    session_id, session_kind, session_version, session_title, metadata_title = (
        _work_session_metadata(task, product_store)
    )
    contract = task.metadata.get("delivery_contract")
    contract = contract if isinstance(contract, Mapping) else {}
    return ProjectRunBrief(
        run_id=run_id,
        project_id=project_id,
        operation_id=str(task.metadata.get("sustained_operation_id") or ""),
        work_session_id=session_id,
        work_session_kind=session_kind,
        work_session_version=session_version,
        plan_id=str(task.metadata.get("plan_id") or ""),
        work_item_id=str(task.metadata.get("work_item_id") or ""),
        source_kind=str(task.metadata.get("source_kind") or session_kind),
        title=(metadata_title or session_title or task.objective[:120]),
        task_id=task.task_id,
        task_type=task.task_type,
        objective=task.objective,
        status=summary.status.value,
        terminal_reason=(
            summary.terminal_reason.value if summary.terminal_reason else ""
        ),
        agent_role=summary.agent_role,
        preset_id=summary.preset_id,
        target_context=summary.target_context,
        continuity_mode=summary.continuity_mode,
        environment_profile=str(task.metadata.get("environment_profile") or ""),
        delivery_mode=str(contract.get("verification_mode") or ""),
        adapter_id=str(task.adapter_id or contract.get("adapter_id") or ""),
        config_snapshot_id=str(task.metadata.get("config_snapshot_id") or ""),
        scope_snapshot_id=str(task.metadata.get("scope_snapshot_id") or ""),
        finding_count=len(view.findings),
        evidence_count=len(view.evidence),
        report_status=view.report.status,
        created_at=_as_datetime(run_row.get("created_at")),
        updated_at=_as_datetime(run_row.get("updated_at")),
    )


def build_project_run_briefs(
    project_id: str,
    *,
    runtime_store: Any,
    product_store: RuntimeV3ProductStore,
) -> tuple[ProjectRunBrief, ...]:
    projector = RuntimeV3ViewModelProjector()
    briefs: list[ProjectRunBrief] = []
    for run_id, task, row in _project_runs(project_id, runtime_store):
        view = projector.project(run_id, runtime_store)
        briefs.append(
            _run_brief(
                project_id=project_id,
                run_id=run_id,
                task=task,
                run_row=row,
                view=view,
                product_store=product_store,
            )
        )
    briefs.sort(
        key=lambda item: (
            item.updated_at or datetime.min.replace(tzinfo=timezone.utc),
            item.run_id,
        ),
        reverse=True,
    )
    return tuple(briefs)


def build_run_briefs_by_project(
    project_ids: list[str] | tuple[str, ...],
    *,
    runtime_store: Any,
    product_store: RuntimeV3ProductStore,
) -> dict[str, tuple[ProjectRunBrief, ...]]:
    """Project run briefs for several projects from one scan of Run rows."""

    requested = set(str(item) for item in project_ids if str(item))
    if not requested:
        return {}
    grouped = project_runs_by_project(runtime_store)
    projector = RuntimeV3ViewModelProjector()
    result: dict[str, tuple[ProjectRunBrief, ...]] = {}
    for project_id in requested:
        briefs: list[ProjectRunBrief] = []
        for run_id, task, row in grouped.get(project_id, ()):
            view = projector.project(run_id, runtime_store)
            briefs.append(
                _run_brief(
                    project_id=project_id,
                    run_id=run_id,
                    task=task,
                    run_row=row,
                    view=view,
                    product_store=product_store,
                )
            )
        briefs.sort(
            key=lambda item: (
                item.updated_at
                or datetime.min.replace(tzinfo=timezone.utc),
                item.run_id,
            ),
            reverse=True,
        )
        result[project_id] = tuple(briefs)
    return result

