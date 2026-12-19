"""Endpoint-level coverage: discovered endpoints vs endpoints actually probed.

The defect this guards: a crawler finds a module index full of endpoints, the
run probes three of them, and the remaining ones disappear without a trace -
neither the report, the depth panel nor the agent context mentions that they
were seen and never requested.  Coverage must therefore be *derived* from the
recorded surface and the recorded tool calls, and the unprobed remainder must
be reported explicitly.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))

from netsec_control_plane.endpoint_coverage import (  # noqa: E402
    build_endpoint_coverage,
    canonical_endpoint,
)
from netsec_v2_contracts import canonical_endpoint as contract_canonical  # noqa: E402


def _assessment(
    *,
    urls: tuple[str, ...] = ("http://app.test:8080/",),
    observed_paths: tuple[str, ...] = (),
    api_endpoints: tuple[str, ...] = (),
    admin_interfaces: tuple[str, ...] = (),
    login_interfaces: tuple[str, ...] = (),
) -> SimpleNamespace:
    surface = SimpleNamespace(
        urls=urls,
        observed_paths=observed_paths,
        api_endpoints=api_endpoints,
        admin_interfaces=admin_interfaces,
        login_interfaces=login_interfaces,
        upload_endpoints=(),
        service_observations=(),
    )
    return SimpleNamespace(web_surface=surface)


def _tool_call(tool_id: str, arguments: dict) -> SimpleNamespace:
    return SimpleNamespace(
        event_type="agent_runtime.tool_call_completed",
        payload={"tool_id": tool_id, "metadata": {"arguments_preview": arguments}},
    )


def test_canonical_endpoint_is_shared_with_the_contracts_package() -> None:
    assert canonical_endpoint is contract_canonical
    assert canonical_endpoint("http://App.TEST:8080/x/?id=1") == "http://app.test:8080/x"
    assert canonical_endpoint("/relative/path") == ""
    assert canonical_endpoint("") == ""


def test_discovered_endpoints_include_crawled_paths_and_surface_urls() -> None:
    coverage = build_endpoint_coverage(
        _assessment(
            urls=("http://app.test:8080/login.php",),
            observed_paths=("/vulnerabilities/exec/", "/vulnerabilities/captcha/"),
            admin_interfaces=("/admin/",),
        ),
        events=(),
    )
    assert coverage["discovered_count"] == 4
    assert coverage["probed_count"] == 0
    assert coverage["unprobed_count"] == 4
    assert "http://app.test:8080/vulnerabilities/captcha" in [
        canonical_endpoint(item) for item in coverage["unprobed"]
    ]


def test_probed_endpoints_come_from_structured_targets_and_shell_commands() -> None:
    assessment = _assessment(
        observed_paths=(
            "/vulnerabilities/exec/",
            "/vulnerabilities/captcha/",
            "/vulnerabilities/brute/",
        ),
    )
    events = (
        _tool_call("httpx", {"url": "http://app.test:8080/vulnerabilities/exec/"}),
        SimpleNamespace(
            event_type="agent_runtime.tool_call_completed",
            payload={
                "tool_id": "kali_bash_exec",
                "metadata": {
                    "command": [
                        "curl -sk 'http://app.test:8080/vulnerabilities/captcha/' && "
                        "curl -sk 'http://app.test:8080/'",
                    ]
                },
            },
        ),
        _tool_call("curl_http_probe", {"url": "https://intel.example.test/vulns"}),
    )
    coverage = build_endpoint_coverage(assessment, events=events)
    assert coverage["discovered_count"] == 4
    assert coverage["probed_count"] == 3
    assert [canonical_endpoint(item) for item in coverage["unprobed"]] == [
        "http://app.test:8080/vulnerabilities/brute"
    ]
    assert coverage["probed_off_target_count"] == 1
    assert coverage["unprobed_truncated"] == 0


def test_evidence_backed_surface_review_resolves_an_unprobed_endpoint() -> None:
    assessment = _assessment(observed_paths=("/a/", "/b/"))
    events = (
        _tool_call("curl_http_probe", {"url": "http://app.test:8080/a/"}),
        SimpleNamespace(
            event_type="host.tool_batch.completed",
            payload={
                "metadata": {
                    "surface_review_records": [
                        {
                            "endpoint": "http://app.test:8080/b/",
                            "method": "GET",
                            "disposition": "not_applicable",
                            "basis": ["ev-b"],
                            "reason": "control route with no user-controlled sink",
                        }
                    ]
                }
            },
        ),
    )

    coverage = build_endpoint_coverage(assessment, events=events)

    assert coverage["discovered_count"] == 3
    assert coverage["probed_count"] == 1
    assert coverage["surface_reviewed_count"] == 1
    assert coverage["resolved_count"] == 2
    assert coverage["unprobed_count"] == 2
    assert coverage["unresolved_count"] == 1
    assert [canonical_endpoint(item) for item in coverage["unresolved"]] == [
        "http://app.test:8080/"
    ]


def test_host_tool_batch_preview_counts_as_a_real_request() -> None:
    assessment = _assessment(observed_paths=("/vulnerabilities/sqli/", "/a/"))
    events = (
        SimpleNamespace(
            event_type="host.tool_batch.completed",
            payload={
                "recent_results": [
                    {
                        "tool_id": "curl_http_probe",
                        "status": "completed",
                        "request_arguments_preview": json.dumps(
                            {
                                "url": "http://app.test:8080/vulnerabilities/sqli/?id=1"
                            }
                        ),
                    }
                ]
            },
        ),
    )

    coverage = build_endpoint_coverage(assessment, events=events)

    assert coverage["probed_count"] == 1
    assert "http://app.test:8080/vulnerabilities/sqli" not in {
        canonical_endpoint(item) for item in coverage["unprobed"]
    }


def test_tool_output_links_are_discovered_endpoints() -> None:
    event = SimpleNamespace(
        event_type="agent_runtime.tool_call_completed",
        payload={
            "tool_id": "kali_bash_exec",
            "summary": (
                "login_status=302 index_status=200 "
                'href="vulnerabilities/exec/" href="vulnerabilities/xss_d/"'
            ),
            "metadata": {
                "arguments_preview": {
                    "command": "curl http://app.test:8080/index.php",
                    "reason": "enumerate authenticated links",
                }
            },
        },
    )

    coverage = build_endpoint_coverage(_assessment(), events=(event,))

    discovered = {canonical_endpoint(item) for item in coverage["unprobed"]}
    assert "http://app.test:8080/vulnerabilities/exec" in discovered
    assert "http://app.test:8080/vulnerabilities/xss_d" in discovered


def test_external_intel_links_do_not_pollute_target_coverage_or_scope() -> None:
    event = SimpleNamespace(
        event_type="external_mcp.tool_call_completed",
        payload={
            "tool_id": "external_mcp:cve:cve_by_product",
            "summary": (
                "References: http://www.securityfocus.com/bid/306 "
                "http://www.securityfocus.com/archive/1/14215"
            ),
            "metadata": {
                "arguments_preview": {
                    "component": "Apache HTTP Server",
                    "version": "2.4.25",
                }
            },
        },
    )

    coverage = build_endpoint_coverage(_assessment(), events=(event,))

    assert coverage["discovered_count"] == 1
    assert coverage["probed_off_target_count"] == 0
    assert coverage["unprobed"] == ["http://app.test:8080/"]


def test_xml_namespace_urls_do_not_become_the_relative_link_base() -> None:
    event = SimpleNamespace(
        event_type="agent_runtime.tool_call_completed",
        payload={
            "tool_id": "kali_bash_exec",
            "summary": (
                '<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Strict//EN" '
                '"http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd">'
                '<html xmlns="http://www.w3.org/1999/xhtml">'
                '<link rel="stylesheet" href="dvwa/css/login.css">'
            ),
            "metadata": {
                "arguments_preview": {
                    "command": "curl http://app.test:8080/login.php",
                }
            },
        },
    )

    coverage = build_endpoint_coverage(_assessment(), events=(event,))
    discovered = {
        canonical_endpoint(item) for item in coverage["unprobed"]
    }

    assert "http://app.test:8080/dvwa/css/login.css" in discovered
    assert not any("w3.org" in item for item in discovered)


def test_unprobed_list_is_bounded_but_the_count_is_not() -> None:
    paths = tuple(f"/p{index}/" for index in range(75))
    coverage = build_endpoint_coverage(_assessment(observed_paths=paths), events=())
    assert coverage["discovered_count"] == 76
    assert coverage["unprobed_count"] == 76
    assert len(coverage["unprobed_limited"]) == 60
    assert coverage["unprobed_truncated"] == 16


def test_non_probe_events_do_not_count_as_coverage() -> None:
    assessment = _assessment(observed_paths=("/x/",))
    events = (
        SimpleNamespace(
            event_type="agent_runtime.model_call_completed",
            payload={
                "tool_id": "curl",
                "metadata": {"arguments_preview": {"url": "http://app.test:8080/x/"}},
            },
        ),
    )
    coverage = build_endpoint_coverage(assessment, events=events)
    assert coverage["probed_count"] == 0
    assert coverage["unprobed_count"] == 2
