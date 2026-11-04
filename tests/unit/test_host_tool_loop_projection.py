"""The common tool-loop/cockpit read model must include Host target turns."""

from __future__ import annotations

import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_control_plane.app import _agent_tool_loop_turn_records  # noqa: E402


def test_host_target_events_project_into_the_shared_tool_loop_reader() -> None:
    started = datetime(2026, 11, 5, tzinfo=timezone.utc)
    host_run_id = "host_asset_1_handoff_1"
    task_id = "host_stage.eng_1.host_asset_1_handoff_1.run_agent"
    shared = {
        "host_run_id": host_run_id,
        "turn_index": 3,
        "phase_label": "observe",
        "terminal_status": "",
        "hypotheses": [{"id": "H1"}],
        "obligations": [{"id": "obligation:H1"}],
        "evidence_refs": [
            {"evidence_id": "ev_1", "information_source": "observation"},
            {"evidence_id": "ev_2", "information_source": "inference"},
        ],
        "last_decision": {
            "decision": "execute_tools",
            "reason": "model selected tools",
            "tool_ids": ["curl_http_probe", "resource_read"],
        },
        "context_metrics": {"transcript_chars": 1200},
        "model_usage": {"calls": 3, "cache_hit_rate": 0.9},
        "budget": {"tool_calls_used": 4},
    }
    events = (
        SimpleNamespace(
            event_type="host.agent_turn.completed",
            payload=shared,
            run_id=host_run_id,
            event_id="evt_agent",
            actor="host_target_agent",
            created_at=started,
        ),
        SimpleNamespace(
            event_type="host.tool_batch.completed",
            payload={
                **shared,
                "recent_results": [
                    {
                        "call_id": "call_1",
                        "tool_id": "curl_http_probe",
                        "status": "success",
                        "duration_ms": 25,
                    },
                    {
                        "call_id": "call_2",
                        "tool_id": "resource_read",
                        "status": "error",
                        "duration_ms": 5,
                        "error": "not found",
                    },
                ],
            },
            run_id=host_run_id,
            event_id="evt_tools",
            actor="host_target_agent",
            created_at=started + timedelta(seconds=1),
        ),
    )

    turns = _agent_tool_loop_turn_records(
        events,
        task_id=task_id,
        host_run_id=host_run_id,
        limit=50,
    )

    assert len(turns) == 1
    turn = turns[0]
    assert turn.turn_index == 3
    assert turn.chosen_action == "execute_tools"
    assert turn.summary == "model selected tools"
    assert turn.evidence_ref_ids == ("ev_1", "ev_2")
    assert turn.observation_evidence_ref_ids == ("ev_1",)
    assert [call["status"] for call in turn.tool_calls] == ["completed", "failed"]
    assert turn.metadata["source"] == "host_target_session_event"
    assert turn.metadata["model_usage"]["cache_hit_rate"] == 0.9
    # Without the Host run binding the generic task reader must not borrow a
    # different run's events.
    assert _agent_tool_loop_turn_records(events, task_id=task_id, limit=50) == ()
