from __future__ import annotations

import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_v2_contracts import ActionRequest, ActionRequestStatus, AgentEvent  # noqa: E402
from netsec_control_plane.missions import action_requests_from_events  # noqa: E402
from netsec_control_plane.app_helpers import (  # noqa: E402
    _duplicate_host_action_request_ids,
)


def _request() -> ActionRequest:
    return ActionRequest(
        action_request_id="action-l4-invalid",
        engagement_id="eng-1",
        mission_id="mission-1",
        conversation_id="conversation-1",
        graph_run_id="graph-1",
        host_run_id="host-1",
        gate_type="l4_control_validation",
        risk="high",
        title="Review L4 control validation",
        proposed_action="Review L4 control validation before execution.",
    )


def test_superseded_action_request_is_not_an_operator_rejection() -> None:
    request = _request()
    created = AgentEvent(
        event_id="event-created",
        engagement_id="eng-1",
        event_type="action_request.created",
        actor="agent_worker",
        payload={"action_request": request.model_dump(mode="json")},
        created_at=datetime(2026, 10, 26, 1, tzinfo=timezone.utc),
    )
    superseded = AgentEvent(
        event_id="event-superseded",
        engagement_id="eng-1",
        event_type="action_request.superseded",
        actor="platform_integrity",
        payload={
            "action_request_id": request.action_request_id,
            "reason": "The graph returned to the high-risk gate before this request was authorized.",
        },
        created_at=datetime(2026, 10, 26, 2, tzinfo=timezone.utc),
    )

    projected = action_requests_from_events((created, superseded))

    assert projected[0].status is ActionRequestStatus.SUPERSEDED
    assert projected[0].decision is None
    assert projected[0].decided_by is None
    assert projected[0].decided_at is None
    assert "high-risk gate" in (projected[0].decision_reason or "")


def test_only_older_pending_duplicates_are_superseded() -> None:
    current = _request()
    old_pending = current.model_copy(
        update={"action_request_id": "action-old-pending", "status": ActionRequestStatus.WAITING_USER}
    )
    old_completed = current.model_copy(
        update={"action_request_id": "action-old-completed", "status": ActionRequestStatus.COMPLETED}
    )
    other_gate = current.model_copy(
        update={
            "action_request_id": "action-other-gate",
            "gate_type": "high_risk_action",
            "status": ActionRequestStatus.WAITING_USER,
        }
    )

    assert _duplicate_host_action_request_ids(
        (current, old_pending, old_completed, other_gate),
        action_request=current,
        host_run_id="host-1",
    ) == ("action-old-pending",)
