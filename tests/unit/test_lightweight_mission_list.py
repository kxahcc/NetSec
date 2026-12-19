from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import sys
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane.missions import (  # noqa: E402
    _runtime_loaded_skill_refs,
    _runtime_mission_evidence_refs,
    build_lightweight_mission_list,
)
from netsec_v2_contracts import AgentEvent, MissionStatus, MissionType  # noqa: E402


def _engagement():
    return SimpleNamespace(
        engagement_id="eng-light",
        created_at=datetime(2026, 10, 28, tzinfo=timezone.utc),
        scope_snapshot=SimpleNamespace(
            snapshot_id="scope-light",
            allowed_roots=("127.0.0.1/32",),
        ),
    )


def _intake_event(start_phase: str) -> AgentEvent:
    return AgentEvent(
        event_id="evt-intake",
        engagement_id="eng-light",
        event_type="operator_intake.committed",
        actor="operator",
        payload={
            "plan": {
                "start_phase": start_phase,
                "normalized_goal": "Validate the authorized target.",
                "targets": [{"value": "127.0.0.1", "port": 9100}],
            }
        },
        created_at=datetime(2026, 10, 28, tzinfo=timezone.utc),
    )


def _graph_run_completed_event() -> AgentEvent:
    return AgentEvent(
        event_id="evt-graph",
        engagement_id="eng-light",
        event_type="agent_framework.graph_run",
        actor="runtime",
        mission_id="mission.eng-light.recon",
        conversation_id="session.eng-light.supervisor.main",
        graph_run_id="graph.eng-light.supervisor.main",
        payload={"status": "completed"},
        created_at=datetime(2026, 10, 28, 1, tzinfo=timezone.utc),
    )


def test_lightweight_list_derives_primary_web_mission() -> None:
    missions = build_lightweight_mission_list(
        engagement=_engagement(),
        host_runs=(),
        events=(_intake_event("recon"), _graph_run_completed_event()),
    )

    assert len(missions) == 1
    mission = missions[0]
    assert mission.mission_type is MissionType.WEB_ASSET
    assert mission.status is MissionStatus.COMPLETED
    assert mission.title == "Recon · 127.0.0.1:9100"
    assert mission.objective == "Validate the authorized target."
    assert mission.primary_conversation_id


def test_lightweight_list_compares_naive_and_aware_activity_timestamps() -> None:
    engagement = _engagement()
    engagement.created_at = datetime(2026, 10, 28)

    missions = build_lightweight_mission_list(
        engagement=engagement,
        host_runs=(),
        events=(_intake_event("recon"), _graph_run_completed_event()),
    )

    assert len(missions) == 1
    assert missions[0].updated_at.tzinfo is not None
    assert missions[0].updated_at >= datetime(2026, 10, 28, 1, tzinfo=timezone.utc)


def test_lightweight_list_derives_direct_host_mission_and_uses_run_status() -> None:
    host_run = SimpleNamespace(
        run_id="host-run",
        mission_id="mission-host",
        conversation_id="session.eng-light.host",
        graph_run_id="graph-run",
        created_at=datetime(2026, 10, 28, tzinfo=timezone.utc),
        updated_at=datetime(2026, 10, 28, 1, tzinfo=timezone.utc),
        status="succeeded",
        handoff=SimpleNamespace(
            handoff_id="handoff",
            target=SimpleNamespace(
                asset_id="asset",
                domain=None,
                host=None,
                ip="127.0.0.1",
                url=None,
                service=None,
                port=9100,
            ),
        ),
    )

    missions = build_lightweight_mission_list(
        engagement=_engagement(),
        host_runs=(host_run,),
        events=(_intake_event("host_pentest"),),
    )

    assert len(missions) == 1
    mission = missions[0]
    assert mission.mission_type is MissionType.HOST_PENTEST
    assert mission.status is MissionStatus.COMPLETED
    assert mission.parent_mission_id is None
    assert mission.host_run_ids == ("host-run",)
    assert mission.target is not None
    assert mission.target.ip == "127.0.0.1"


def test_completed_graph_is_not_rewritten_by_late_task_cleanup() -> None:
    late_cleanup = AgentEvent(
        event_id="evt-task-cleanup",
        engagement_id="eng-light",
        event_type="agent_runtime.task_updated",
        actor="runtime",
        mission_id="mission.eng-light.recon",
        conversation_id="session.eng-light.supervisor.main",
        payload={"update": {"status": "cancelled"}},
        created_at=datetime(2026, 10, 28, 2, tzinfo=timezone.utc),
    )

    missions = build_lightweight_mission_list(
        engagement=_engagement(),
        host_runs=(),
        events=(
            _intake_event("recon"),
            _graph_run_completed_event(),
            late_cleanup,
        ),
    )

    assert missions[0].status is MissionStatus.COMPLETED


def test_recon_is_completed_once_a_host_handoff_exists() -> None:
    host_run = SimpleNamespace(
        run_id="host-run",
        mission_id="mission-host",
        conversation_id="session.eng-light.host",
        graph_run_id="graph-host",
        created_at=datetime(2026, 10, 28, 1, tzinfo=timezone.utc),
        updated_at=datetime(2026, 10, 28, 2, tzinfo=timezone.utc),
        status="budget_exhausted",
        handoff=SimpleNamespace(
            handoff_id="handoff",
            target=SimpleNamespace(
                asset_id="asset",
                domain=None,
                host=None,
                ip="127.0.0.1",
                url=None,
                service=None,
                port=9100,
            ),
        ),
    )
    waiting_graph = AgentEvent(
        event_id="evt-graph-waiting",
        engagement_id="eng-light",
        event_type="agent_framework.graph_run",
        actor="runtime",
        mission_id="mission.eng-light.recon",
        conversation_id="session.eng-light.supervisor.main",
        graph_run_id="graph.eng-light.supervisor.main",
        payload={"status": "waiting_worker"},
        created_at=datetime(2026, 10, 28, 2, tzinfo=timezone.utc),
    )

    missions = build_lightweight_mission_list(
        engagement=_engagement(),
        host_runs=(host_run,),
        events=(_intake_event("recon"), waiting_graph),
    )

    recon = next(item for item in missions if item.mission_type is MissionType.WEB_ASSET)
    host = next(item for item in missions if item.mission_type is MissionType.HOST_PENTEST)
    assert recon.status is MissionStatus.COMPLETED
    assert host.status is MissionStatus.BUDGET_EXHAUSTED


def test_mission_runtime_counts_include_host_turn_projection() -> None:
    event = SimpleNamespace(
        event_type="host.agent_turn.completed",
        mission_id="mission-host",
        conversation_id="session.eng-light.host",
        run_id="host-run",
        payload={
            "recent_results": [
                {
                    "tool_id": "skill_load",
                    "request_arguments": {"name": "wstg-injection"},
                }
            ],
            "evidence_refs": ["ev-1"],
        },
        evidence_refs=["ev-2"],
    )

    asm_skills, host_skills = _runtime_loaded_skill_refs((event,))
    evidence = _runtime_mission_evidence_refs(
        (event,),
        mission_id="mission-host",
        conversation_id="session.eng-light.host",
        run_ids={"host-run"},
    )

    assert asm_skills == ()
    assert host_skills == ("wstg-injection",)
    assert set(evidence) == {"ev-1", "ev-2"}
    assert len(evidence) == 2


def test_mission_runtime_skill_projection_accepts_documented_argument_shapes() -> None:
    events = (
        SimpleNamespace(
            event_type="host.tool_batch.completed",
            payload={
                "recent_results": [
                    {
                        "tool_id": "skill_load",
                        "request_arguments_preview": '{"skill_name": "wstg-inpv-05"}',
                    },
                    {
                        "tool_id": "skill_load",
                        "request_arguments": {
                            "skill_names": ["file-upload-validation"]
                        },
                    },
                ]
            },
        ),
        SimpleNamespace(
            event_type="agent_runtime.tool_call_started",
            payload={
                "tool_id": "skill_load",
                "task_id": "task.host_pentest.loader",
                "agent_role": "host_pentest",
                "metadata": {
                    "arguments_preview": '{"name":"session-review"}'
                },
            },
        ),
    )

    _asm_skills, host_skills = _runtime_loaded_skill_refs(events)

    assert host_skills == (
        "wstg-inpv-05",
        "file-upload-validation",
        "session-review",
    )
