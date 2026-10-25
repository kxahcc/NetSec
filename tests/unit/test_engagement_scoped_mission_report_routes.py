from __future__ import annotations

import sys
from pathlib import Path

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "web-intel-agent"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "skill-service"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "knowledge-service"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))

from netsec_control_plane import create_app  # noqa: E402
from netsec_control_plane.mission_identity import stage1_mission_id  # noqa: E402


def test_mission_reports_and_report_can_be_read_from_the_engagement_scope() -> None:
    engagement_id = "eng-scoped-mission-report-api-1"
    mission_id = stage1_mission_id(engagement_id)

    with TestClient(create_app()) as client:
        created = client.post(
            "/engagements",
            json={"engagement_id": engagement_id, "root_domains": ["example.test"]},
        )
        assert created.status_code == 200

        lifecycle = client.get(
            f"/engagements/{engagement_id}/missions/{mission_id}/reports"
            "?language=zh-CN&kind=results"
        )
        assert lifecycle.status_code == 200
        assert lifecycle.json()["mission_id"] == mission_id

        report = client.get(
            f"/engagements/{engagement_id}/missions/{mission_id}/report"
            "?language=zh-CN&kind=results&view=latest"
        )
        assert report.status_code == 200
        assert report.json()["report_id"].startswith("rpt_")
