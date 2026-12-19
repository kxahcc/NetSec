"""Every request path must count as coverage - not just the agent's tool calls.

Two lanes issue real requests without ever emitting ``tool_call_completed``:
the deterministic Stage 1 web-surface probe (recorded as
``web_surface.assessed`` with its command lines) and the capability probe lane
(``capability_probe_executed`` with ``probe_url``).  If coverage only read tool
calls, those endpoints would be reported as "never requested" while the run had
in fact requested them - a false gap that is as misleading as a false all-clear.
"""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))

from netsec_control_plane.endpoint_coverage import build_endpoint_coverage  # noqa: E402


def _assessment(*paths: str) -> SimpleNamespace:
    surface = SimpleNamespace(
        urls=("http://app.test:8080/",),
        observed_paths=paths,
        api_endpoints=(),
        admin_interfaces=(),
        login_interfaces=(),
        upload_endpoints=(),
        service_observations=(),
    )
    return SimpleNamespace(web_surface=surface)


def test_web_surface_assessed_envelopes_count_as_probes() -> None:
    event = SimpleNamespace(
        event_type="web_surface.assessed",
        payload={
            "tool_result_envelopes": [
                {
                    "tool_id": "httpx",
                    "command": ["pd-httpx", "-u", "http://app.test:8080/vulnerabilities/exec/"],
                },
                {
                    "tool_id": "katana",
                    "command": ["katana", "-u", "http://app.test:8080/", "-jsonl"],
                },
            ]
        },
    )
    coverage = build_endpoint_coverage(
        _assessment("/vulnerabilities/exec/", "/vulnerabilities/captcha/"),
        events=(event,),
    )
    assert coverage["unprobed"] == ["http://app.test:8080/vulnerabilities/captcha/"]
    assert "httpx" in coverage["probe_tools"]


def test_capability_probe_urls_count_only_when_the_probe_ran() -> None:
    ran = SimpleNamespace(
        event_type="agent_runtime.capability_probe_executed",
        payload={"probe_class": "weak_session", "outcome": "confirmed",
                 "probe_url": "http://app.test:8080/vulnerabilities/weak_id/"},
    )
    skipped = SimpleNamespace(
        event_type="agent_runtime.capability_probe_executed",
        payload={"probe_class": "dom_xss", "outcome": "skipped",
                 "probe_url": "http://app.test:8080/vulnerabilities/xss_d/"},
    )
    coverage = build_endpoint_coverage(
        _assessment("/vulnerabilities/weak_id/", "/vulnerabilities/xss_d/"),
        events=(ran, skipped),
    )
    assert "http://app.test:8080/vulnerabilities/weak_id/" not in coverage["unprobed"]
    assert "http://app.test:8080/vulnerabilities/xss_d/" in coverage["unprobed"]


def test_host_tool_batch_results_count_as_probes() -> None:
    event = SimpleNamespace(
        event_type="host.tool_batch.completed",
        payload={
            "host_run_id": "host-1",
            "recent_results": [
                {
                    "call_id": "call-1",
                    "tool_id": "curl_http_probe",
                    "status": "success",
                    "request_arguments": {
                        "url": "http://app.test:8080/vulnerabilities/sqli/?id=1"
                    },
                }
            ],
        },
    )

    coverage = build_endpoint_coverage(
        _assessment("/vulnerabilities/sqli/", "/vulnerabilities/upload/"),
        events=(event,),
    )

    assert coverage["unprobed"] == [
        "http://app.test:8080/",
        "http://app.test:8080/vulnerabilities/upload/",
    ]
    assert coverage["probed_count"] == 1


def test_host_discovered_links_are_not_lost_when_page_text_is_compacted() -> None:
    event = SimpleNamespace(
        event_type="host.tool_batch.completed",
        payload={
            "host_run_id": "host-1",
            "recent_results": [],
            "discovered_endpoints": [
                {
                    "endpoint": "http://app.test:8080/vulnerabilities/exec/",
                    "method": "GET",
                    "source_ref": "ev-index",
                }
            ],
        },
    )

    coverage = build_endpoint_coverage(
        _assessment("/vulnerabilities/captcha/"),
        events=(event,),
    )

    assert "http://app.test:8080/vulnerabilities/exec/" in coverage["unprobed"]


def test_truncated_preview_urls_are_not_endpoints() -> None:
    event = SimpleNamespace(
        event_type="host.tool_batch.completed",
        payload={
            "host_run_id": "host-1",
            "recent_results": [
                {
                    "call_id": "call-1",
                    "tool_id": "kali_bash_exec",
                    "status": "success",
                    "summary": "observed http://app.test:8080/vulnerabi...\n{",
                    "request_arguments": {
                        "command": "curl http://app.test:8080/vulnerabilities/captcha/"
                    },
                }
            ],
        },
    )

    coverage = build_endpoint_coverage(
        _assessment("/vulnerabilities/captcha/"),
        events=(event,),
    )

    assert coverage["unprobed"] == ["http://app.test:8080/"]
    assert coverage["probed_count"] == 1
