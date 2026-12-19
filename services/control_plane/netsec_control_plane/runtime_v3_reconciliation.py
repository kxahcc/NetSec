from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any

from netsec_runtime_v3_contracts import RunStatus

from .agent_runtime import (
    AgentRuntimeTaskCreateRequest,
    build_runtime_explicit_tasks,
    task_from_create_request,
)
from .event_emitter import emit_control_plane_event


_RUN_TO_TASK_STATUS: dict[RunStatus, str] = {
    RunStatus.PLANNED: "running",
    RunStatus.RUNNING: "running",
    RunStatus.PAUSED: "waiting_user",
    RunStatus.SUCCEEDED: "completed",
    RunStatus.PARTIAL: "blocked",
    RunStatus.FAILED: "failed",
    RunStatus.CANCELLED: "cancelled",
}


@dataclass(frozen=True)
class RuntimeV3Reconciliation:
    run_id: str
    changed: bool
    task_id: str = ""
    reason: str = ""


class RuntimeV3ControlPlaneReconciler:
    """Project durable V3 run truth into the control-plane compatibility task.

    V3 owns execution state. This reconciler only repairs the read/compatibility
    projection after a crash or a missed callback; it never writes V3 state from
    control-plane task metadata.
    """

    def __init__(self, *, runtime_store: Any, control_store: Any) -> None:
        self.runtime_store = runtime_store
        self.control_store = control_store

    def reconcile_all(self, *, limit: int = 500) -> tuple[RuntimeV3Reconciliation, ...]:
        results: list[RuntimeV3Reconciliation] = []
        for row in self.runtime_store.list_runs(limit=limit):
            try:
                results.append(self.reconcile_run(str(row["run_id"])))
            except Exception as exc:  # noqa: BLE001 - supervisor must keep running
                results.append(
                    RuntimeV3Reconciliation(
                        run_id=str(row.get("run_id") or ""),
                        changed=False,
                        reason=f"reconciliation_error:{type(exc).__name__}",
                    )
                )
        return tuple(results)

    def reconcile_run(self, run_id: str) -> RuntimeV3Reconciliation:
        run_task = self.runtime_store.task(run_id)
        engagement_id = str(run_task.metadata.get("engagement_id") or "").strip()
        if not engagement_id:
            return RuntimeV3Reconciliation(run_id=run_id, changed=False, reason="unscoped")

        events = self.control_store.list_events(engagement_id)
        tasks = build_runtime_explicit_tasks(
            engagement_id=engagement_id,
            events=events,
            current_phase="runtime_v3",
        )
        requested_task_id = str(
            run_task.metadata.get("control_plane_task_id") or ""
        ).strip()
        current = next(
            (
                item
                for item in tasks
                if item.task_id == requested_task_id
                or str(item.metadata.get("runtime_v3_run_id") or "") == run_id
            ),
            None,
        )
        task_id = requested_task_id or (current.task_id if current else "")
        if not task_id:
            return RuntimeV3Reconciliation(run_id=run_id, changed=False, reason="unbound")

        run_row = self.runtime_store.run_row(run_id)
        status = RunStatus(str(run_row.get("status") or RunStatus.PLANNED.value))
        reason = str(run_row.get("terminal_reason") or "")
        task_status = _RUN_TO_TASK_STATUS[status]
        mission_id = str(
            run_task.metadata.get("control_plane_mission_id")
            or (current.mission_id if current else "")
            or ""
        )
        conversation_id = str(
            run_task.metadata.get("control_plane_conversation_id")
            or (current.conversation_id if current else "")
            or ""
        )
        metadata = {
            "execution_owner": "runtime_v3",
            "runtime_v3_run_id": run_id,
            "runtime_v3_status": status.value,
        }
        if reason:
            metadata["runtime_v3_reason"] = reason
        if (
            current is not None
            and current.status in {"completed", "failed", "cancelled"}
            and current.status != task_status
        ):
            metadata["authority"] = "runtime_v3_truth_projection"
        summary = f"Runtime V3 reconciled: {status.value}"
        if reason:
            summary += f"/{reason}"
        signature = hashlib.sha256(
            json.dumps(
                {
                    "run_id": run_id,
                    "task_id": task_id,
                    "status": task_status,
                    "reason": reason,
                    "current_status": current.status if current else "",
                    "current_updated_at": (
                        current.updated_at.isoformat() if current else ""
                    ),
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
        ).hexdigest()[:24]

        if current is None:
            projected = task_from_create_request(
                engagement_id=engagement_id,
                current_phase="runtime_v3",
                request=AgentRuntimeTaskCreateRequest(
                    agent_role="supervisor",
                    status=task_status,
                    mission_id=mission_id,
                    conversation_id=conversation_id,
                    title=run_task.objective[:120],
                    objective=run_task.objective,
                    phase="runtime_v3",
                    worker_kind="supervisor",
                    priority=100,
                    actor_id="runtime_v3",
                    metadata=metadata,
                    runtime_v3_run_id=run_id,
                ),
            ).model_copy(update={"task_id": task_id})
            emit_control_plane_event(
                self.control_store,
                engagement_id,
                event_id=f"runtime-v3-project-create-{signature}",
                event_type="agent_runtime.task_created",
                actor="runtime_v3",
                mission_id=mission_id or None,
                conversation_id=conversation_id or None,
                payload={"task": projected.model_dump(mode="json")},
            )
            return RuntimeV3Reconciliation(
                run_id=run_id,
                changed=True,
                task_id=task_id,
                reason="projected_missing_task",
            )

        expected = {**current.metadata, **metadata}
        if current.status == task_status and expected == current.metadata:
            return RuntimeV3Reconciliation(
                run_id=run_id,
                changed=False,
                task_id=task_id,
                reason="consistent",
            )
        emit_control_plane_event(
            self.control_store,
            engagement_id,
            event_id=f"runtime-v3-project-update-{signature}",
            event_type="agent_runtime.task_updated",
            actor="runtime_v3",
            mission_id=mission_id or None,
            conversation_id=conversation_id or None,
            payload={
                "task_id": task_id,
                "update": {
                    "status": task_status,
                    "runtime_v3_run_id": run_id,
                    "summary": summary,
                    "metadata": metadata,
                },
            },
        )
        return RuntimeV3Reconciliation(
            run_id=run_id,
            changed=True,
            task_id=task_id,
            reason="projected_terminal_state",
        )
