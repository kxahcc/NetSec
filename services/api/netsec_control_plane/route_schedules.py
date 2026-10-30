from __future__ import annotations
from __future__ import annotations
from .event_emitter import emit_control_plane_event

from datetime import datetime, timezone
from typing import Any
from starlette.exceptions import HTTPException as StarletteHTTPException

from .agent_runtime import (
    AgentRuntimeTaskCreateRequest,
)
from .schedules import ScheduleRule, due_schedules
# NOTE: no names from the wildcard imports are used by this module.




def register_schedules_routes(
    app: Any,
    *,
    _audit_governance: Any,
    _require_admin: Any,
    active_schedule_registry: Any,
    active_store: Any,
    create_engagement_agent_runtime_task: Any,
) -> None:
    @app.get("/schedules")
    def list_schedules() -> dict[str, Any]:
        return {"schedules": [rule.__dict__ for rule in active_schedule_registry.list()]}
    @app.put("/schedules/{schedule_id}")
    def upsert_schedule(schedule_id: str, request: dict[str, Any]) -> dict[str, Any]:
        _require_admin()
        rule = ScheduleRule(
            schedule_id=schedule_id,
            cron=str(request.get("cron") or "0 3 * * 0"),
            action=str(request.get("action") or "rescan"),
            engagement_id=str(request.get("engagement_id") or ""),
            payload=dict(request.get("payload") or {}),
            enabled=bool(request.get("enabled", True)),
        )
        return {"schedule": active_schedule_registry.upsert(rule).__dict__}
    @app.put("/schedules")
    def upsert_schedule_without_id() -> dict[str, Any]:
        # Missing id -> the Web client calls PUT /schedules/ (no path id).
        raise StarletteHTTPException(
            status_code=400,
            detail="schedule_id is required: fill the Schedule ID field (PUT /schedules/{schedule_id})",
        )
    @app.delete("/schedules/{schedule_id}")
    def delete_schedule(schedule_id: str) -> dict[str, Any]:
        _require_admin()
        return {"deleted": active_schedule_registry.delete(schedule_id)}
    @app.post("/schedules:check")
    def check_schedules() -> dict[str, Any]:
        _require_admin()
        now = datetime.now(timezone.utc)
        triggered: list[dict[str, Any]] = []
        for rule in due_schedules(active_schedule_registry, now):
            payload = {
                    "schedule_id": rule.schedule_id,
                    "cron": rule.cron,
                    "action": rule.action,
                    "engagement_id": rule.engagement_id,
                    "payload": rule.payload or {},
                    "triggered_at": now.isoformat(),
                }
            action_result: dict[str, Any] = {"action": rule.action}
            if rule.engagement_id:
                try:
                    active_store.get_engagement(rule.engagement_id)
                    event = emit_control_plane_event(active_store,
                        rule.engagement_id,
                        event_type="schedule.triggered",
                        actor="system:schedules",
                        payload=payload,
                    )
                    event_id = event.event_id
                    if rule.action == "rescan":
                        created = create_engagement_agent_runtime_task(
                            rule.engagement_id,
                            AgentRuntimeTaskCreateRequest(
                                agent_role="web_asset_intelligence",
                                worker_kind="passive_recon",
                                title="Scheduled passive rescan",
                                objective=(
                                    "Scheduled passive rescan: rediscover candidate assets and "
                                    "refresh boundary evidence without target-facing actions."
                                ),
                                    priority=80,
                                    actor_id="system:schedules",
                            ),
                        )
                        action_result["task_id"] = created.task.task_id
                    elif rule.action == "report":
                        emit_control_plane_event(active_store,
                            rule.engagement_id,
                            event_type="report.generation_requested",
                            actor="system:schedules",
                            payload={"schedule_id": rule.schedule_id, "payload": rule.payload or {}},
                        )
                except Exception:  # noqa: BLE001 - fall back to governance audit.
                    _audit_governance("schedule.triggered", payload, actor="system:schedules")
                    event_id = ""
            else:
                _audit_governance("schedule.triggered", payload, actor="system:schedules")
                event_id = ""
            triggered.append(
                {
                    "schedule_id": rule.schedule_id,
                    "action": rule.action,
                    "event_id": event_id,
                    "engagement_id": rule.engagement_id,
                    **action_result,
                }
            )
        return {"checked_at": now.isoformat(), "triggered": triggered}
