from __future__ import annotations
from __future__ import annotations
from .event_emitter import emit_control_plane_event

import json
from typing import Any
from netsec_v2_contracts import (
    ContractViolation,
)
from .agent_runtime import (
    AgentRuntimeTaskCreateRequest,
)
from .playbooks import playbook_run_payload, summarize_playbook_runs
# NOTE: no names from the wildcard imports are used by this module.




def register_playbooks_routes(
    app: Any,
    *,
    active_playbook_registry: Any,
    active_store: Any,
    create_engagement_agent_runtime_task: Any,
) -> None:
    @app.get("/playbooks")
    def list_playbooks() -> dict[str, Any]:
        return {"playbooks": [playbook.__dict__ for playbook in active_playbook_registry.list()]}
    @app.post("/playbooks/{playbook_id}:run")
    def run_playbook(playbook_id: str, request: dict[str, Any]) -> dict[str, Any]:
        playbook = active_playbook_registry.get(playbook_id)
        if playbook is None or not playbook.enabled:
            raise ContractViolation(f"unknown or disabled playbook {playbook_id}")
        engagement_id = str(request.get("engagement_id") or "").strip()
        if not engagement_id:
            raise ContractViolation("engagement_id is required")
        active_store.get_engagement(engagement_id)
        context = dict(request.get("context") or {})
        run_payload = playbook_run_payload(playbook, context)
        started = emit_control_plane_event(active_store,
            engagement_id,
            event_type="playbook.run_started",
            actor=str(request.get("actor_id") or "operator"),
            payload=run_payload,
        )
        created_tasks: list[dict[str, Any]] = []
        for index, step in enumerate(run_payload["steps"]):
            created = create_engagement_agent_runtime_task(
                engagement_id,
                AgentRuntimeTaskCreateRequest(
                    agent_role="host_pentest" if step.get("gate") else "supervisor",
                    title=f"Playbook {playbook.name} step {index + 1}: {step['title']}",
                    objective=(
                        f"Execute playbook step {index + 1} ({step['tool_id']}) with "
                        f"arguments {json.dumps(step.get('arguments') or {}, ensure_ascii=False)}; "
                        f"evidence_required={step.get('evidence_required')}."
                    ),
                    priority=70,
                    actor_id=str(request.get("actor_id") or "operator"),
                    metadata={
                        "playbook_id": playbook.playbook_id,
                        "playbook_step_index": index,
                        "tool_id": step.get("tool_id"),
                    },
                ),
            )
            created_tasks.append(
                {
                    "step_index": index,
                    "task_id": created.task.task_id,
                    "tool_id": step.get("tool_id"),
                }
            )
        return {
            "playbook_id": playbook.playbook_id,
            "run_event_id": started.event_id,
            "created_tasks": created_tasks,
            "step_count": len(run_payload["steps"]),
        }
    @app.get("/playbooks/{playbook_id}/runs")
    def playbook_runs(playbook_id: str) -> dict[str, Any]:
        events = tuple(
            event
            for engagement in active_store.list_engagements()
            for event in active_store.list_events(engagement.engagement_id)
        )
        summary = summarize_playbook_runs(events)
        return {
            "playbook_id": playbook_id,
            "summary": next(
                (row for row in summary["runs"] if row["playbook_id"] == playbook_id),
                {
                    "playbook_id": playbook_id,
                    "name": playbook_id,
                    "version": "",
                    "run_count": 0,
                    "completed": 0,
                    "failed": 0,
                    "success_rate": 0.0,
                },
            ),
        }
