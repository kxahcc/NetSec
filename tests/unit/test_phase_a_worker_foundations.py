from __future__ import annotations

import sys
from pathlib import Path

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "web-intel-agent"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "skill-service"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "knowledge-service"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))

from netsec_control_plane import EngagementCreateRequest, InMemoryControlPlaneStore, create_app  # noqa: E402
from netsec_control_plane.agent_worker_runner import _direct_model_tools, _direct_tool_names  # noqa: E402


HOST_REQUIRED_TOOLS = {
    "kali_bash_exec",
    "local_file_read",
    "local_file_write_artifact",
    "nmap_scan",
    "metasploit_module_search",
    "msfrpcd_status_check",
    "curl_http_probe",
    "nuclei_safe_templates",
    "ffuf_content_discovery",
    "sqlmap_safe_probe",
    "zap_active_scan",
    "browser_verify",
    "secret_scan_run",
    "api_contract_plan",
    "cve_lookup",
    "test_identity_read",
    "hydra_wordlist_brute",
}


def _tool_name(tool: dict[str, object]) -> str:
    function = tool.get("function")
    if isinstance(function, dict):
        return str(function.get("name") or tool.get("name") or "")
    return str(tool.get("name") or "")


def _catalog_row(
    tool_id: str,
    *,
    callable_: bool = True,
    gated: bool = False,
    risk: str = "low",
) -> dict[str, object]:
    return {
        "tool_id": tool_id,
        "title": tool_id,
        "source": "native_registry",
        "tool_interface": "native_adapter",
        "callable": callable_,
        "visible_to_llm": True,
        "availability": "available",
        "requires_human_gate": gated,
        "input_schema": {"type": "object", "properties": {"target": {"type": "string"}}},
        "phases": ("all",),
        "risk_level": risk,
        "notes": f"{tool_id} adapter",
    }


def _host_envelope(*, phase: str = "l3_safe_validation") -> dict[str, object]:
    tool_ids = sorted(HOST_REQUIRED_TOOLS)
    return {
        "agent_role": "host_pentest",
        "node_phase": phase,
        "tool_catalog": {
            "callable_tools": [
                _catalog_row(tool_id) for tool_id in tool_ids if tool_id != "sqlmap_safe_probe"
            ],
            "gated_tools": [_catalog_row("sqlmap_safe_probe", gated=True, risk="high")],
            "external_mcp_tools": [],
        },
    }


# ---------------------------------------------------------------------------
# G1: role-required tools must be directly visible to the model
# ---------------------------------------------------------------------------


def test_g1_host_pentest_required_tools_are_directly_visible() -> None:
    tools = _direct_model_tools(envelope=_host_envelope(), cap=64)
    names = {_tool_name(tool) for tool in tools}
    assert HOST_REQUIRED_TOOLS.issubset(names)


def test_g1_gated_required_tool_visible_even_with_small_cap() -> None:
    tools = _direct_model_tools(envelope=_host_envelope(), cap=8)
    names = {_tool_name(tool) for tool in tools}
    assert "sqlmap_safe_probe" in names
    assert "curl_http_probe" in names
    assert "nmap_scan" in names


def test_g1_direct_tool_names_match_direct_tools() -> None:
    envelope = _host_envelope()
    names = set(_direct_tool_names(envelope=envelope, cap=64))
    direct = {_tool_name(tool) for tool in _direct_model_tools(envelope=envelope, cap=64)}
    assert names == direct


def test_g1_missing_tools_are_not_advertised() -> None:
    envelope = _host_envelope()
    envelope["tool_catalog"]["callable_tools"] = [  # type: ignore[index]
        row
        for row in envelope["tool_catalog"]["callable_tools"]  # type: ignore[index]
        if str(row["tool_id"]) != "nmap_scan"
    ]
    tools = _direct_model_tools(envelope=envelope, cap=64)
    names = {_tool_name(tool) for tool in tools}
    assert "nmap_scan" not in names


# ---------------------------------------------------------------------------
# G4: production engagements auto-enable the worker pool
# ---------------------------------------------------------------------------


def test_g4_production_engagement_auto_enables_worker_pool() -> None:
    client = TestClient(create_app())
    created = client.post(
        "/engagements",
        json={"engagement_id": "eng-auto-pool-1", "root_domains": ["example.test"]},
    )
    assert created.status_code == 200
    status = client.get("/engagements/eng-auto-pool-1/agent-runtime/worker-pool").json()
    assert status["policy"]["enabled"] is True
    assert status["policy"]["paused"] is False
    assert status["policy"]["dispatch"]["dry_run"] is False
    assert status["desired_state"] == "running"


def test_g4_demo_engagement_keeps_worker_pool_disabled() -> None:
    client = TestClient(create_app())
    created = client.post(
        "/engagements",
        json={
            "engagement_id": "eng-demo-pool-1",
            "root_domains": ["example.test"],
            "demo_mode": True,
        },
    )
    assert created.status_code == 200
    status = client.get("/engagements/eng-demo-pool-1/agent-runtime/worker-pool").json()
    assert status["policy"]["enabled"] is False
    assert status["desired_state"] == "disabled"


def test_g4_pre_existing_production_engagement_defaults_pool_enabled() -> None:
    store = InMemoryControlPlaneStore()
    store.create_engagement(
        EngagementCreateRequest(engagement_id="eng-old-pool-1", root_domains=("example.test",))
    )
    client = TestClient(create_app(store=store))
    status = client.get("/engagements/eng-old-pool-1/agent-runtime/worker-pool").json()
    assert status["policy"]["enabled"] is True
    assert status["policy"]["dispatch"]["dry_run"] is False
    assert status["desired_state"] == "running"


# ---------------------------------------------------------------------------
# G6: worker report lease must match the active lease
# ---------------------------------------------------------------------------


def _create_and_claim_task(client: TestClient, engagement_id: str) -> tuple[str, str]:
    created = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks",
        json={
            "agent_role": "web_asset_intelligence",
            "worker_kind": "web_surface",
            "title": "lease enforcement task",
            "objective": "verify lease enforcement",
            "priority": 80,
            "actor_id": "operator",
        },
    )
    assert created.status_code == 200
    task_id = created.json()["task"]["task_id"]
    claimed = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks:claim-next",
        json={
            "agent_role": "web_asset_intelligence",
            "worker_kind": "web_surface",
            "holder_id": "worker-a",
            "worker_id": "worker-a",
            "include_planned": True,
        },
    )
    assert claimed.status_code == 200
    assert claimed.json()["claimed"] is True
    lease_id = claimed.json()["task"]["lease"]["lease_id"]
    return task_id, lease_id


def _report_payload(lease_id: str, *, worker_id: str = "worker-b") -> dict[str, object]:
    return {
        "actor_id": "agent_worker",
        "lease_id": lease_id,
        "worker_id": worker_id,
        "holder_id": worker_id,
        "status": "completed",
        "summary": "stale worker claims completion",
        "next_action": "none",
        "release_lease": True,
        "metadata": {},
    }


def test_g6_worker_report_with_mismatched_lease_returns_409() -> None:
    client = TestClient(create_app())
    engagement_id = "eng-lease-mismatch-1"
    client.post("/engagements", json={"engagement_id": engagement_id, "root_domains": ["example.test"]})
    task_id, _lease_id = _create_and_claim_task(client, engagement_id)

    wrong = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks/{task_id}:worker-report",
        json=_report_payload("lease-wrong"),
    )
    assert wrong.status_code == 409

    missing = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks/{task_id}:worker-report",
        json=_report_payload(""),
    )
    assert missing.status_code == 409

    events = client.get(f"/engagements/{engagement_id}/events").json()["events"]
    assert not any(
        event["event_type"] == "agent_runtime.worker_reported"
        and event["payload"].get("task_id") == task_id
        for event in events
    )


def test_g6_worker_report_with_matching_lease_succeeds() -> None:
    client = TestClient(create_app())
    engagement_id = "eng-lease-match-1"
    client.post("/engagements", json={"engagement_id": engagement_id, "root_domains": ["example.test"]})
    task_id, lease_id = _create_and_claim_task(client, engagement_id)

    correct = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks/{task_id}:worker-report",
        json=_report_payload(lease_id, worker_id="worker-a"),
    )
    assert correct.status_code == 200
    payload = correct.json()
    assert payload["report_id"]
    assert payload["task"]["lease"]["lease_id"] == lease_id


def test_terminal_worker_report_survives_a_watchdog_lease_release() -> None:
    client = TestClient(create_app())
    engagement_id = "eng-lease-terminal-audit-1"
    client.post(
        "/engagements",
        json={"engagement_id": engagement_id, "root_domains": ["example.test"]},
    )
    task_id, lease_id = _create_and_claim_task(client, engagement_id)
    released = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks/{task_id}:release",
        json={
            "lease_id": lease_id,
            "status": "ready",
            "actor_id": "watchdog",
            "reason": "wall-clock watchdog released the attempt",
            "metadata": {"watchdog_reclaimed": True},
        },
    )
    assert released.status_code == 200

    report = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks/{task_id}:worker-report",
        json=_report_payload(lease_id, worker_id="worker-a"),
    )

    assert report.status_code == 200
    assert report.json()["task"]["status"] == "completed"


def test_operator_release_still_rejects_a_stale_terminal_report() -> None:
    client = TestClient(create_app())
    engagement_id = "eng-lease-operator-release-1"
    client.post(
        "/engagements",
        json={"engagement_id": engagement_id, "root_domains": ["example.test"]},
    )
    task_id, lease_id = _create_and_claim_task(client, engagement_id)
    released = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks/{task_id}:release",
        json={
            "lease_id": lease_id,
            "status": "ready",
            "actor_id": "operator",
            "reason": "operator is reassigning the work",
        },
    )
    assert released.status_code == 200

    report = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks/{task_id}:worker-report",
        json=_report_payload(lease_id, worker_id="worker-a"),
    )

    assert report.status_code == 409
