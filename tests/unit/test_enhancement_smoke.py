from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from fastapi.testclient import TestClient  # noqa: E402
from netsec_control_plane import (  # noqa: E402
    EngagementCreateRequest,
    InMemoryControlPlaneStore,
    ServerSettings,
    create_app,
)


def _client() -> tuple[TestClient, InMemoryControlPlaneStore, str]:
    store = InMemoryControlPlaneStore()
    app = create_app(store=store, settings=ServerSettings(host="127.0.0.1", port=8000))
    client = TestClient(app)
    store.create_engagement(
        EngagementCreateRequest(engagement_id="eng-smoke-1", root_domains=("example.test",))
    )
    return client, store, "eng-smoke-1"


def test_enhancement_capabilities_api_smoke(tmp_path: Path) -> None:
    client, _, engagement = _client()

    # Channel journal + steering
    response = client.post(
        f"/engagements/{engagement}/channel-journal:record",
        json={
            "actor_id": "operator",
            "channel_id": "https://app.example.test/login",
            "kind": "web",
            "verdict": "unresolved",
            "next_action": "probe with http_replay",
        },
    )
    assert response.status_code == 200, response.text
    assert client.get(f"/engagements/{engagement}/channel-journal").json()["count"] >= 1

    # Canary lifecycle: seen -> confirmed
    created = client.post(
        f"/engagements/{engagement}/canaries:create",
        json={"actor_id": "operator", "kind": "parameter", "target": "https://app.example.test/item?id=1"},
    ).json()["canary"]
    value = created["value"]
    seen = client.post(
        f"/engagements/{engagement}/canaries:observe",
        json={"actor_id": "operator", "text": f"SELECT {value}", "location": "response"},
    )
    assert seen.status_code == 200, seen.text
    confirmed = client.post(
        f"/engagements/{engagement}/canaries:observe",
        json={
            "actor_id": "operator",
            "canary_id": created["canary_id"],
            "location": "storage",
        },
    )
    assert confirmed.status_code == 200
    assert confirmed.json()["status"] == "confirmed"

    # PoC contract verified by canary
    poc = client.post(
        f"/engagements/{engagement}/pocs",
        json={
            "actor_id": "operator",
            "title": "sqli proof",
            "success_criteria": {"canary_id": created["canary_id"]},
        },
    ).json()
    verified = client.post(
        f"/engagements/{engagement}/pocs/{poc['poc_id']}:verify",
        json={
            "actor_id": "operator",
            "canary_hits": [created["canary_id"]],
        },
    )
    assert verified.status_code == 200
    assert verified.json()["verdict"] == "validated"

    # Web traffic templates + scope guard on intruder
    template = client.post(
        f"/engagements/{engagement}/web-traffic/templates",
        json={"actor_id": "operator", "method": "GET", "url": "https://evil.test/x"},
    ).json()
    denied = client.post(
        f"/engagements/{engagement}/web-traffic/intruder:run",
        json={
            "actor_id": "operator",
            "template_id": template["template_id"],
            "insertion_point": "query:id",
            "payloads": ["1"],
        },
    )
    assert denied.status_code == 400

    # API contract import + plan -> channels
    contract = client.post(
        f"/engagements/{engagement}/api-contracts:import",
        json={
            "actor_id": "operator",
            "source": "openapi",
            "name": "demo",
            "base_url": "https://app.example.test",
            "spec": {
                "paths": {
                    "/orders": {
                        "post": {"operationId": "createOrder", "requestBody": {"required": True}},
                    }
                }
            },
        },
    ).json()
    planned = client.post(
        f"/engagements/{engagement}/api-contracts/{contract['contract_id']}:plan",
        json={"actor_id": "operator"},
    )
    assert planned.status_code == 200
    assert planned.json()["count"] >= 1
    assert client.get(f"/engagements/{engagement}/channel-journal").json()["count"] >= 2

    # Payload generation
    payloads = client.post(
        f"/engagements/{engagement}/payloads:generate",
        json={"actor_id": "operator", "payload_class": "sqli", "limit": 5},
    )
    assert payloads.status_code == 200
    assert payloads.json()["count"] == 5

    # Secret scan on artifact under tmp
    secret_file = tmp_path / "tmp" / "leak.txt"
    secret_file.parent.mkdir(parents=True)
    secret_file.write_text("token=ghp_1234567890abcdefghijklmnopqrstuvwxyz", encoding="utf-8")
    scanned = client.post(
        f"/engagements/{engagement}/secret-scan:run",
        json={"actor_id": "operator", "path": str(secret_file)},
    )
    assert scanned.status_code == 200
    assert scanned.json()["count"] >= 1

    # Evidence diff
    diff = client.post(
        f"/engagements/{engagement}/evidence-diff:compare",
        json={
            "actor_id": "operator",
            "baseline": {"response_status": 200, "body_preview": "ok"},
            "candidate": {"response_status": 500, "body_preview": "error marker"},
            "markers": ["marker"],
        },
    )
    assert diff.status_code == 200
    assert diff.json()["differential"] is True

    # Stage gate + RoE + CVE + learning + consistency + graph + usage
    assert client.post(
        f"/engagements/{engagement}/stage-gates:evaluate",
        json={"actor_id": "operator", "stage": "asset_discovery", "state": {"approved_assets": 1}},
    ).status_code == 200
    roe = client.post(
        f"/engagements/{engagement}/roe",
        json={"actor_id": "operator", "scope_roots": ["example.test"], "destructive_max_score": 2},
    )
    assert roe.status_code == 200
    allowed = client.post(
        f"/engagements/{engagement}/roe:check",
        json={"actor_id": "operator", "tool_id": "curl_http_probe", "arguments": {"url": "https://app.example.test/"}},
    )
    assert allowed.status_code == 200 and allowed.json()["allowed"] is True
    denied = client.post(
        f"/engagements/{engagement}/roe:check",
        json={"actor_id": "operator", "tool_id": "kali_bash_exec", "arguments": {"command": "echo hi"}},
    )
    assert denied.status_code == 200 and denied.json()["allowed"] is False
    assert client.post(
        f"/engagements/{engagement}/cve-intel:lookup",
        json={"actor_id": "operator", "component": "jquery", "version": "1.11.3"},
    ).json()["count"] >= 1
    assert client.post(
        f"/engagements/{engagement}/learning:generate",
        json={"actor_id": "operator"},
    ).status_code == 200
    assert client.post(
        f"/engagements/{engagement}/subagent-consistency:check",
        json={"actor_id": "operator"},
    ).status_code == 200
    assert client.get(f"/engagements/{engagement}/channel-graph").status_code == 200
    assert client.get(f"/engagements/{engagement}/capability-usage").status_code == 200

    # Browser session + SPA snapshot
    session = client.post(
        f"/engagements/{engagement}/browser-sessions",
        json={"actor_id": "operator", "target": "https://app.example.test/"},
    ).json()
    assert client.post(
        f"/engagements/{engagement}/browser-sessions/{session['session_id']}:observe",
        json={"actor_id": "operator", "response_status": 200},
    ).status_code == 200
    assert client.post(
        f"/engagements/{engagement}/spa-snapshots",
        json={"actor_id": "operator", "target": "https://app.example.test/", "routes": ["/login"]},
    ).status_code == 200

    # Action governance lifecycle
    action = client.post(
        f"/engagements/{engagement}/actions:register",
        json={"actor_id": "operator", "tool_id": "local_file_write_artifact", "arguments": {"path": "artifacts/x"}},
    ).json()["action"]
    assert action["destructive_score"] >= 3
    assert client.post(
        f"/engagements/{engagement}/actions/{action['action_id']}:execute",
        json={"actor_id": "operator"},
    ).status_code == 200
    assert client.post(
        f"/engagements/{engagement}/actions/{action['action_id']}:rollback",
        json={"actor_id": "operator", "note": "cleanup"},
    ).status_code == 200

    # ZAP status is guarded (integration disabled/failed on this host)
    zap = client.get(f"/engagements/{engagement}/zap:status")
    assert zap.status_code == 200
    assert "ok" in zap.json()
