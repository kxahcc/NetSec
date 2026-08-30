from netsec_control_plane.workspace_state import WorkspaceState
from netsec_control_plane.workspace_state import Channel, CONFIRMED
from netsec_control_plane.workspace_reporting import (
    report_findings_from_state,
    workspace_evidence_refs,
    workspace_validation_findings,
)


def test_report_findings_from_state_confirmed_only():
    state = WorkspaceState(engagement_id="eng_1", findings={
        "f1": {"status": "confirmed", "evidence_refs": ["ev_1"]},
        "f2": {"status": "candidate", "evidence_refs": []},
    })
    items = report_findings_from_state(state)
    assert len(items) == 1
    assert items[0]["finding_id"] == "f1"
    assert items[0]["evidence_ids"] == ["ev_1"]


def test_workspace_validation_findings_are_report_rows():
    state = WorkspaceState(
        engagement_id="eng_1",
        findings={"f1": {"status": "confirmed", "evidence_refs": ["ev_1"], "category": "sqli", "target": "http://t/login", "validation_depth": "l5_impact"}},
        evidence={"ev_1": {"evidence_id": "ev_1", "tool_id": "sqlmap", "summary": "readback", "url": "http://t/login", "artifact_uri": "artifacts/runs/x"}},
    )
    rows = workspace_validation_findings(state)
    assert len(rows) == 1
    assert rows[0]["status"] == "completed"
    assert rows[0]["title"]
    assert rows[0]["category"] == "sqli"
    assert rows[0]["evidence_refs"] == ["ev_1"]


def test_workspace_evidence_refs_shape():
    state = WorkspaceState(
        engagement_id="eng_1",
        evidence={"ev_1": {"evidence_id": "ev_1", "tool_id": "curl", "url": "http://t", "artifact_uri": "artifacts/runs/x"}},
    )
    refs = workspace_evidence_refs(state)
    assert len(refs) == 1
    assert refs[0].evidence_id == "ev_1"
    assert refs[0].target_binding.url == "http://t"


def test_report_findings_from_state_includes_confirmed_channels():
    state = WorkspaceState(
        engagement_id="eng_1",
        channels={"candidate:observed-setup": Channel(channel_id="candidate:observed-setup", category="access_control", target="/setup.php", status=CONFIRMED, evidence_refs=["ev_1"])},
        evidence={"ev_1": {"evidence_id": "ev_1", "tool_id": "curl_http_probe", "summary": "setup accessible", "url": "/setup.php"}},
    )
    items = report_findings_from_state(state)
    assert any(item["finding_id"] == "candidate:observed-setup" for item in items)


def test_workspace_validation_findings_clean_raw_evidence():
    state = WorkspaceState(
        engagement_id="eng_1",
        findings={"f1": {"status": "confirmed", "evidence_refs": ["ev_raw"], "category": "auth", "validation_depth": "l5_impact"}},
        evidence={"ev_raw": {
            "evidence_id": "ev_raw",
            "tool_id": "curl_http_probe",
            "summary": "HTTP/1.1 200 OK\nContent-Type: text/html\n\n<!DOCTYPE html><html>",
            "command": ["curl", "-i", "-sS", "http://t/login.php"],
            "url": "http://t/login.php",
            "artifact_uri": "artifacts/runs/x",
        }},
    )
    rows = workspace_validation_findings(state)
    assert rows
    assert "HTTP/1.1" not in rows[0]["summary"]
    assert rows[0]["poc"] == "curl -i -sS http://t/login.php"
    assert not rows[0]["poc"].startswith("[")
