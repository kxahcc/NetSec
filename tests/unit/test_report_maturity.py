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


def _seed_engagement(client, eng_id: str) -> str:
    response = client.post(
        "/engagements",
        json={"engagement_id": eng_id, "root_domains": ["example.test"], "risk_mode": "manual_review"},
    )
    assert response.status_code == 200, response.text
    ingested = client.post(
        f"/engagements/{eng_id}/assets:ingest",
        json={
            "discoveries": [
                {
                    "asset_type": "subdomain",
                    "value": "www.example.test",
                    "source_id": "manual-1",
                    "source_type": "operator_manual",
                }
            ]
        },
    )
    assert ingested.status_code == 200, ingested.text
    asset_id = ingested.json()["assets"][0]["asset_id"]
    approved = client.post(
        f"/engagements/{eng_id}/assets:approve",
        json={"asset_ids": [asset_id], "actor_id": "operator"},
    )
    assert approved.status_code == 200, approved.text
    probed = client.post(
        f"/engagements/{eng_id}/web-surface:probe",
        json={
            "asset_ids": [asset_id],
            "actor_id": "operator",
            "profile": {
                "dry_run": True,
                "include_tlsx": False,
                "include_wafw00f": False,
                "include_cdncheck": False,
            },
        },
    )
    assert probed.status_code == 200, probed.text
    prepared = client.post(
        f"/engagements/{eng_id}/host-runs:prepare",
        json={"asset_ids": [asset_id], "actor_id": "operator", "max_steps": 3},
    )
    assert prepared.status_code == 200, prepared.text
    return asset_id


def test_project_report_stage_rollup_and_narrative_fallback(monkeypatch) -> None:
    monkeypatch.setenv("NETSEC_REPORT_NARRATIVE", "0")
    client = TestClient(create_app())
    eng_id = "eng-report-maturity-1"
    _seed_engagement(client, eng_id)

    live = client.get(f"/engagements/{eng_id}/report?view=live")
    assert live.status_code == 200, live.text
    payload = live.json()
    sections = {section["section_id"]: section for section in payload["sections"]}
    assert "stage_reports" in sections, list(sections)
    assert sections["stage_reports"]["items"], "project report should roll up stage reports"

    draft = client.post(
        f"/engagements/{eng_id}/reports:draft",
        json={"actor_id": "operator", "response_language": "en-US", "note": "maturity"},
    )
    assert draft.status_code == 200, draft.text
    draft_payload = draft.json()
    assert draft_payload["lifecycle_status"] == "draft"
    assert draft_payload["narrative"]
    assert "Findings narrative" in draft_payload["markdown"]


def test_host_mission_report_includes_web_assessment_context(monkeypatch) -> None:
    monkeypatch.setenv("NETSEC_REPORT_NARRATIVE", "0")
    client = TestClient(create_app())
    eng_id = "eng-report-maturity-2"
    _seed_engagement(client, eng_id)

    missions = client.get("/missions").json()["missions"]
    host_mission = next(
        (
            item
            for item in missions
            if item["engagement_id"] == eng_id and item["mission_type"] == "host_pentest"
        ),
        None,
    )
    assert host_mission is not None, "prepared host run should expose a Host mission"
    live = client.get(f"/missions/{host_mission['mission_id']}/report?view=live")
    assert live.status_code == 200, live.text
    payload = live.json()
    sections = {section["section_id"]: section for section in payload["sections"]}
    assert "web_surface" in sections, list(sections)
    assert "web_findings" in sections, list(sections)
    assert any("www.example.test" in str(item) for item in sections["web_surface"]["items"])
    assert payload["metrics"].get("model_provider") or payload["metrics"].get("model")