from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import sys
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_control_plane.missions import build_lightweight_mission_list  # noqa: E402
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


def test_lightweight_list_derives_primary_web_mission() -> None:
    missions = build_lightweight_mission_list(
        engagement=_engagement(),
        host_runs=(),
        events=(_intake_event("recon"),),
    )

    assert len(missions) == 1
    mission = missions[0]
    assert mission.mission_type is MissionType.WEB_ASSET
    assert mission.status is MissionStatus.PLANNED
    assert mission.title == "Recon · 127.0.0.1:9100"
    assert mission.objective == "Validate the authorized target."
    assert mission.primary_conversation_id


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
