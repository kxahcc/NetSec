"""AgentInstance tree projection for a persisted Runtime V3 Run."""

from __future__ import annotations

from typing import Any

from netsec_runtime_v3_contracts import RunEventType, RunSummary, TaskSpec

from agent.runtime import RuntimeV3ViewModelProjector

from .runtime_v3_product_models import AgentInstanceNode, RunAgentTree


def _task_project_id(task: TaskSpec) -> str:
    return str(task.metadata.get("project_id") or "")


def build_run_agent_tree(
    run_id: str,
    *,
    runtime_store: Any,
) -> RunAgentTree:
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
            reasoning_effort=str(task.metadata.get("reasoning_effort") or ""),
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
                reasoning_effort=str(payload.get("reasoning_effort") or ""),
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
