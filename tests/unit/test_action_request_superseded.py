from __future__ import annotations

import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_v2_contracts import ActionRequest, ActionRequestStatus, AgentEvent  # noqa: E402
from netsec_control_plane.missions import action_requests_from_events  # noqa: E402
from netsec_control_plane.app_helpers import (  # noqa: E402
    _duplicate_host_action_request_ids,
    _host_interrupt_action_request,
    _latest_completed_run_agent_next_action,
)
from netsec_agent_framework.legacy_host_stage_graph import HostPentestStageState  # noqa: E402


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


def test_high_risk_request_names_target_proposal_and_evidence() -> None:
    completed = AgentEvent(
        event_id="event-run-agent-completed",
        engagement_id="eng-1",
        event_type="agent_runtime.task_updated",
        actor="worker",
        run_id="host-1",
        payload={
            "task_id": "host_stage.eng-1.host-1.run_agent",
            "update": {
                "status": "completed",
                "next_action": "Verify default credentials and config.inc.php readability.",
            },
        },
        created_at=datetime(2026, 10, 26, 1, tzinfo=timezone.utc),
    )
    state = HostPentestStageState(
        mission_id="mission-1",
        conversation_id="conversation-1",
        graph_run_id="graph-1",
        host_run_id="host-1",
        target_asset_id="asset-1",
        target="http://127.0.0.1:9100/",
        evidence_refs=("ev-1", "ev-2"),
    )

    assert (
        _latest_completed_run_agent_next_action((completed,), "host-1")
        == "Verify default credentials and config.inc.php readability."
    )
    request = _host_interrupt_action_request(
        engagement_id="eng-1",
        state=state,
        node_id="host_high_risk_gate",
        interrupt_payload={"gate_type": "high_risk_action", "interrupt_id": "interrupt-1"},
        checkpoint_id="checkpoint-1",
        graph_thread_id="thread-1",
        model_next_action="Verify default credentials and config.inc.php readability.",
    )

    assert "http://127.0.0.1:9100/" in request.proposed_action
    assert "Verify default credentials and config.inc.php readability." in request.proposed_action
    assert "ev-1, ev-2" in request.proposed_action
    assert "single-use" in request.proposed_action
    assert request.target is not None
    assert request.target.url == "http://127.0.0.1:9100/"
