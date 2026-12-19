from __future__ import annotations

import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))

from netsec_control_plane.app_helpers import _stateful_event_signature
from netsec_v2_contracts import AgentEvent  # noqa: E402


def _event(event_type: str, event_id: str) -> AgentEvent:
    return AgentEvent(
        event_id=event_id,
        engagement_id="eng",
        event_type=event_type,
        actor="test",
        payload={},
        created_at=datetime.now(timezone.utc),
    )


def test_flow_state_signature_invalidates_on_gate_and_task_events() -> None:
    base = (_event("assets.ingested", "e1"), _event("agent_framework.graph_run", "e2"))
    signature = _stateful_event_signature(base)
    assert _stateful_event_signature(base + (_event("agent_runtime.task_released", "e3"),)) != signature
    assert _stateful_event_signature(base + (_event("agent_runtime.task_heartbeat", "e3"),)) != signature
    assert _stateful_event_signature(base + (_event("action_request.created", "e3"),)) != signature
    assert _stateful_event_signature(base + (_event("agent_runtime.tool_loop_turn_recorded", "e3"),)) == signature


def test_flow_state_signature_invalidates_on_worker_pool_pause_or_resume() -> None:
    """Pool pause/resume must bust the projection cache.

    Session status is projected from the worker-pool policy.  When the pool
    event was absent from the signature, a snapshot cached while the pool was
    paused kept the session "paused" for the whole cache TTL after the
    operator resumed, so the task centre and the session disagreed.
    """
    base = (_event("assets.ingested", "e1"),)
    signature = _stateful_event_signature(base)
    assert (
        _stateful_event_signature(base + (_event("agent_runtime.worker_pool_configured", "e2"),))
        != signature
    )
