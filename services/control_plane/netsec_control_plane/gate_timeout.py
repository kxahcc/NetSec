from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any


DEFAULT_GATE_REMINDER_SECONDS = 1800.0
DEFAULT_GATE_DEGRADE_SECONDS = 7200.0
DEFAULT_GATE_AUTO_REJECT_SECONDS = 86400.0


@dataclass(frozen=True)
class GateTimeoutPolicy:
    """Remind -> degrade -> auto-reject ladder for pending Human Gates (G30)."""

    reminder_seconds: float = DEFAULT_GATE_REMINDER_SECONDS
    degrade_seconds: float = DEFAULT_GATE_DEGRADE_SECONDS
    auto_reject_seconds: float = DEFAULT_GATE_AUTO_REJECT_SECONDS
    enabled: bool = True


def apply_gate_timeout_policy(
    action_requests: Any,
    events: tuple[Any, ...],
    *,
    policy: GateTimeoutPolicy | None = None,
) -> tuple[dict[str, Any], ...]:
    """Apply the Human-Gate timeout ladder and record every system action.

    Pending action requests older than ``reminder_seconds`` receive a reminder
    event; past ``degrade_seconds`` they receive a degradation event with a
    low-risk alternative suggestion; past ``auto_reject_seconds`` they are
    rejected by the system with an audited ``action_request.decided`` event so
    a stale gate can never block a mission forever.
    """

    effective = policy or GateTimeoutPolicy()
    if not effective.enabled:
        return ()
    existing_markers = {
        (str(event.payload.get("action_request_id") or ""), event.event_type)
        for event in events
        if isinstance(event.payload, dict) and event.event_type.startswith("action_request.gate_")
    }
    now = datetime.now(timezone.utc)
    appended: list[dict[str, Any]] = []
    for request in action_requests:
        if request.status.value not in {"waiting_user", "proposed"}:
            continue
        request_id = request.action_request_id
        age_seconds = max(0.0, (now - request.created_at).total_seconds())
        if age_seconds >= effective.auto_reject_seconds:
            if ("reject", "action_request.decided") not in {
                (str(event.payload.get("decision") or ""), event.event_type)
                for event in events
                if isinstance(event.payload, dict) and event.payload.get("action_request_id") == request_id
            }:
                appended.append(
                    {
                        "event_type": "action_request.decided",
                        "actor": "system:gate_timeout",
                        "run_id": request.host_run_id,
                        "mission_id": request.mission_id,
                        "conversation_id": request.conversation_id,
                        "graph_run_id": request.graph_run_id,
                        "payload": {
                            "action_request_id": request_id,
                            "decision": "reject",
                            "actor_id": "system:gate_timeout",
                            "reason": "auto-rejected by gate timeout policy after no operator decision",
                            "requested_resume_payload": {},
                        },
                    }
                )
                appended.append(
                    {
                        "event_type": "action_request.gate_timeout_rejected",
                        "actor": "system:gate_timeout",
                        "run_id": request.host_run_id,
                        "mission_id": request.mission_id,
                        "conversation_id": request.conversation_id,
                        "graph_run_id": request.graph_run_id,
                        "payload": {
                            "action_request_id": request_id,
                            "age_seconds": round(age_seconds, 1),
                            "policy": "remind_then_degrade_then_reject",
                        },
                    }
                )
            continue
        if (
            age_seconds >= effective.degrade_seconds
            and (request_id, "action_request.gate_degraded") not in existing_markers
        ):
            appended.append(
                {
                    "event_type": "action_request.gate_degraded",
                    "actor": "system:gate_timeout",
                    "run_id": request.host_run_id,
                    "mission_id": request.mission_id,
                    "conversation_id": request.conversation_id,
                    "graph_run_id": request.graph_run_id,
                    "payload": {
                        "action_request_id": request_id,
                        "age_seconds": round(age_seconds, 1),
                        "degradation": (
                            "Operator gate remains open; prefer a low-risk read-only alternative or narrow the "
                            "proposed action instead of waiting for the high-risk path."
                        ),
                    },
                }
            )
            continue
        if (
            age_seconds >= effective.reminder_seconds
            and (request_id, "action_request.gate_reminder") not in existing_markers
        ):
            appended.append(
                {
                    "event_type": "action_request.gate_reminder",
                    "actor": "system:gate_timeout",
                    "run_id": request.host_run_id,
                    "mission_id": request.mission_id,
                    "conversation_id": request.conversation_id,
                    "graph_run_id": request.graph_run_id,
                    "payload": {
                        "action_request_id": request_id,
                        "age_seconds": round(age_seconds, 1),
                        "reminder": "This Human Gate is still awaiting a decision; approve, reject or adjust the mission.",
                    },
                }
            )
    return tuple(appended)
