"""Run task briefs and AgentInstance tree projection for R2 projects."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Mapping

from netsec_runtime_v3_contracts import (
    RunEventType,
    RunViewModel,
    TaskSpec,
)

from agent.runtime import RuntimeV3ViewModelProjector

from .runtime_v3_product_models import (
    AgentInstanceNode,
    ProjectRunBrief,
    RunAgentTree,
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
            kind = kind or session.kind.value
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


def build_run_agent_tree(
    run_id: str,
    *,
    runtime_store: Any,
) -> RunAgentTree:
    from netsec_runtime_v3_contracts import RunSummary

    task = runtime_store.task(run_id)
    events = runtime_store.events(run_id)
    projector = RuntimeV3ViewModelProjector()
    view = projector.project(run_id, runtime_store)
    summary: RunSummary = view.summary
    project_id = _task_project_id(task)
    nodes: dict[str, AgentInstanceNode] = {}
    order: list[str] = []
    root_id = task.agent_instance_id or summary.agent_instance_id
    if root_id:
        nodes[root_id] = AgentInstanceNode(
            agent_instance_id=root_id,
            role=summary.agent_role,
            preset_id=summary.preset_id,
            status=summary.status.value,
            task_id=task.task_id,
            effective_profile_hash=summary.effective_profile_hash,
            objective=task.objective,
            task_type=task.task_type,
            target_context=summary.target_context,
            continuity_mode=summary.continuity_mode,
            max_steps=int(task.metadata.get("max_steps") or 0),
            reasoning_effort=str(
                task.metadata.get("reasoning_effort") or ""
            ),
        )
        order.append(root_id)
    terminal_map = {
        RunEventType.AGENT_INSTANCE_COMPLETED: "completed",
        RunEventType.AGENT_INSTANCE_PAUSED: "paused",
        RunEventType.AGENT_INSTANCE_CANCELLED: "cancelled",
    }
    for event in events:
        if event.event_type not in {
            RunEventType.AGENT_INSTANCE_STARTED,
            *terminal_map,
        }:
            continue
        payload = event.payload
        instance_id = str(payload.get("agent_instance_id") or event.correlation_id or "")
        if not instance_id:
            continue
        if event.event_type is RunEventType.AGENT_INSTANCE_STARTED:
            parent_id = str(payload.get("parent_agent_instance_id") or "")
            node = AgentInstanceNode(
                agent_instance_id=instance_id,
                parent_agent_instance_id=parent_id,
                role=str(payload.get("role") or ""),
                preset_id=str(payload.get("preset_id") or ""),
                status="running",
                task_id=str(payload.get("task_id") or ""),
                effective_profile_hash=str(payload.get("effective_profile_hash") or ""),
                objective=str(payload.get("objective") or "")[:4000],
                task_type=str(payload.get("task_type") or ""),
                target_context=str(payload.get("target_context") or ""),
                continuity_mode=str(payload.get("continuity_mode") or ""),
                max_steps=int(payload.get("max_steps") or 0),
                reasoning_effort=str(
                    payload.get("reasoning_effort") or ""
                ),
            )
            nodes[instance_id] = node
            if instance_id not in order:
                order.append(instance_id)
            continue
        current = nodes.get(instance_id)
        if current is None:
            current = AgentInstanceNode(agent_instance_id=instance_id)
            if instance_id not in order:
                order.append(instance_id)
        nodes[instance_id] = current.model_copy(
            update={
                "status": terminal_map[event.event_type],
                "result_summary": str(
                    payload.get("answer")
                    or payload.get("summary")
                    or payload.get("reason")
                    or ""
                )[:4000],
            }
        )
    evidence_counts: dict[str, int] = {}
    for event in events:
        if event.event_type is not RunEventType.EVIDENCE_BOUND:
            continue
        owner = str(event.payload.get("agent_instance_id") or root_id)
        if owner:
            evidence_counts[owner] = evidence_counts.get(owner, 0) + 1
    for node_id, node in tuple(nodes.items()):
        nodes[node_id] = node.model_copy(
            update={"evidence_count": evidence_counts.get(node_id, 0)}
        )
    for node_id in list(nodes):
        node = nodes[node_id]
        parent_id = node.parent_agent_instance_id
        if parent_id and parent_id not in nodes:
            nodes[parent_id] = AgentInstanceNode(
                agent_instance_id=parent_id,
                status="running" if node.status == "running" else "completed",
            )
            order.insert(0, parent_id)
    return RunAgentTree(
        run_id=run_id,
        project_id=project_id,
        root_agent_instance_id=root_id,
        nodes=tuple(nodes[node_id] for node_id in order if node_id in nodes),
    )

