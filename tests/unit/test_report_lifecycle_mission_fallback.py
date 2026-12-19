from __future__ import annotations

import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))

from netsec_control_plane.report_lifecycle import (  # noqa: E402
    ReportLifecycleListResponse,
    ReportLifecycleRevision,
    mission_projection_from_project_report,
)


def _revision(report_id: str, mission_id: str, *, status: str = "draft") -> ReportLifecycleRevision:
    return ReportLifecycleRevision(
        document_id="reportdoc_project",
        report_id=report_id,
        engagement_id="eng-1",
        mission_id=mission_id,
        conversation_id="session.supervisor",
        revision=1,
        status=status,
        response_language="zh-CN",
        title="Host result",
        source_report_id="source-1",
        source_sha256="source-sha",
        markdown_sha256="markdown-sha",
        created_at=datetime.now(timezone.utc),
    )


def test_project_report_with_matching_mission_is_visible_from_current_task() -> None:
    project = ReportLifecycleListResponse(
        engagement_id="eng-1",
        revisions=(
            _revision("host-report", "mission-host"),
            _revision("recon-report", "mission-recon"),
        ),
        latest=_revision("host-report", "mission-host"),
    )

    mission = mission_projection_from_project_report(
        project,
        mission_id="mission-host",
        conversation_id="session.host",
    )

    assert [row.report_id for row in mission.revisions] == ["host-report"]
    assert mission.latest is not None and mission.latest.report_id == "host-report"
    assert mission.conversation_id == "session.host"


def test_unrelated_project_report_is_not_exposed_as_mission_report() -> None:
    project = ReportLifecycleListResponse(
        engagement_id="eng-1",
        revisions=(_revision("recon-report", "mission-recon"),),
    )

    mission = mission_projection_from_project_report(
        project,
        mission_id="mission-host",
        conversation_id="session.host",
    )

    assert mission.revisions == ()
    assert mission.latest is None
