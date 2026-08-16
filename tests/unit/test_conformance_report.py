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


def test_conformance_report_tracks_expected_vs_implemented_flow() -> None:
    client = TestClient(create_app())
    client.post(
        "/engagements",
        json={
            "engagement_id": "eng-conformance",
            "root_domains": ["example.test"],
            "risk_mode": "manual_review",
        },
    )
    ingested = client.post(
        "/engagements/eng-conformance/assets:ingest",
        json={
            "discoveries": [
                {
                    "asset_type": "subdomain",
                    "value": "www.example.test",
                    "source_id": "fixture",
                    "source_type": "offline_fixture",
                }
            ]
        },
    )
    asset_id = ingested.json()["assets"][0]["asset_id"]

    early = client.get("/engagements/eng-conformance/conformance")
    assert early.status_code == 200
    early_payload = early.json()
    assert early_payload["schema_version"] == "netsec.conformance/1"
    assert early_payload["metrics"]["offline_eval_status"] == "passed"
    assert any("No approved assets" in gap for gap in early_payload["top_gaps"])

    client.post(
        "/engagements/eng-conformance/assets:approve",
        json={"asset_ids": [asset_id], "actor_id": "operator", "reason": "owned fixture"},
    )
    client.post(
        "/engagements/eng-conformance/web-surface:probe",
        json={
            "asset_ids": [asset_id],
            "actor_id": "operator",
            "profile": {
                "dry_run": True,
                "include_tlsx": False,
                "include_wafw00f": False,
                "include_cdncheck": False,
                "include_katana": True,
                "include_nuclei_safe": True,
            },
        },
    )
    prepared = client.post(
        "/engagements/eng-conformance/host-runs:prepare",
        json={"asset_ids": [asset_id], "actor_id": "operator", "max_steps": 3},
    )
    assert prepared.status_code == 200

    response = client.get("/engagements/eng-conformance/conformance")
    assert response.status_code == 200
    payload = response.json()
    assert payload["overall_status"] in {"aligned", "partially_aligned"}
    assert payload["alignment_score"] >= early_payload["alignment_score"]
    capabilities = {item["capability_id"]: item for item in payload["capabilities"]}
    assert capabilities["cap.llm_first_decision_envelope"]["status"] in {"missing", "partial", "met"}
    assert capabilities["cap.two_stage_flow"]["status"] == "met"
    assert capabilities["cap.scope_approval_gate"]["status"] == "met"
    assert capabilities["cap.web_asset_intelligence"]["status"] == "met"
    assert capabilities["cap.offline_eval_replay"]["status"] == "met"
    assert capabilities["cap.host_pentest_agent_runtime"]["status"] in {"partial", "needs_runtime_validation"}
    assert capabilities["cap.host_proof_loop_migration"]["status"] in {"partial", "needs_runtime_validation", "missing"}
    assert capabilities["cap.long_task_session_runtime"]["status"] in {"partial", "needs_runtime_validation"}
    assert "unified_runtime=True" in capabilities["cap.host_pentest_agent_runtime"]["evidence"]
    assert "graph_entrypoints=True" in capabilities["cap.host_pentest_agent_runtime"]["evidence"]
    assert "websocket_endpoint=/engagements/{engagement_id}/events:ws" in capabilities["cap.long_task_session_runtime"]["evidence"]
    assert payload["maintenance_notes"]


def test_conformance_report_can_skip_offline_eval() -> None:
    client = TestClient(create_app())
    client.post(
        "/engagements",
        json={
            "engagement_id": "eng-conformance-skip",
            "root_domains": ["example.test"],
            "risk_mode": "manual_review",
        },
    )

    response = client.get("/engagements/eng-conformance-skip/conformance?include_offline_eval=false")

    assert response.status_code == 200
    payload = response.json()
    capabilities = {item["capability_id"]: item for item in payload["capabilities"]}
    assert payload["metrics"]["offline_eval_status"] == "not_run"
    assert capabilities["cap.offline_eval_replay"]["status"] == "needs_runtime_validation"


def test_finding_remediation_is_vulnerability_specific() -> None:
    from types import SimpleNamespace
    from netsec_control_plane.reporting import _finding_remediation

    sqli = _finding_remediation(SimpleNamespace(category="sqli", title="DVWA SQL injection module"))
    assert "parameterized queries" in sqli and "least-privilege" in sqli

    ci = _finding_remediation(SimpleNamespace(category="command_injection", title="DVWA command injection module"))
    assert "shell commands" in ci and "allow-lists" in ci

    creds = _finding_remediation(SimpleNamespace(category="auth", title="DVWA default credentials login wall"))
    assert "Default accounts" in creds or "default accounts" in creds

    disclosure = _finding_remediation(SimpleNamespace(category="info_disclosure", title="DVWA version disclosure"))
    assert "banners" in disclosure or "banner" in disclosure

    headers = _finding_remediation(SimpleNamespace(category="security_misconfiguration", title="Missing security headers"))
    assert "HSTS" in headers

    # old generic fallback stays for unknown families
    generic = _finding_remediation(SimpleNamespace(category="other", title="unusual observation"))
    assert "Triage" in generic
