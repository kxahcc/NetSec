from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))

from netsec_agent_framework.host_coverage_contract import (  # noqa: E402
    proof_lane_contract,
    surface_frontier_priority,
)
from netsec_agent_framework.host_target_loop import (  # noqa: E402
    HostTargetLoopState,
    unvisited_surface_endpoints,
)


def test_frontier_priority_is_structural_and_does_not_require_a_vulnerability_name() -> None:
    high, high_reasons = surface_frontier_priority(
        "http://target.test/app/upload",
        method="POST",
        peer_endpoints=("http://target.test/app/query",),
        source_ref="html_form_action",
    )
    low, low_reasons = surface_frontier_priority(
        "http://target.test/docs/reference.pdf",
        method="GET",
    )

    assert high > low
    assert "shares_application_parent_with_observed_surface" in high_reasons
    assert "file_or_artifact_boundary:upload" in high_reasons
    assert "static_asset:.pdf" in low_reasons


def test_unreviewed_frontier_ranks_application_boundaries_without_dropping_unknowns() -> None:
    state = HostTargetLoopState(
        engagement_id="eng-frontier-priority",
        host_run_id="run-frontier-priority",
        target="http://target.test/",
        risk_mode="open_mode",
        input_points=[
            {
                "endpoint": "http://target.test/vulnerabilities/query",
                "method": "GET",
                "location": "query",
                "name": "id",
                "declared_type": "text",
            }
        ],
        discovered_endpoints=[
            {"endpoint": "http://target.test/docs/reference.pdf", "method": "GET"},
            {"endpoint": "http://target.test/vulnerabilities/xss_r", "method": "GET"},
            {"endpoint": "http://target.test/unknown/opaque-route", "method": "GET"},
            {"endpoint": "http://target.test/vulnerabilities/upload", "method": "POST"},
            {"endpoint": "http://target.test/setup.php", "method": "GET"},
        ],
    )

    frontier = unvisited_surface_endpoints(state, limit=None)
    endpoints = [row["endpoint"] for row in frontier]

    assert endpoints[:3] == [
        "http://target.test/vulnerabilities/upload",
        "http://target.test/vulnerabilities/xss_r",
        "http://target.test/setup.php",
    ]
    assert "http://target.test/unknown/opaque-route" in endpoints
    assert endpoints[-1] == "http://target.test/docs/reference.pdf"
    assert [row["frontier_priority"] for row in frontier] == sorted(
        (row["frontier_priority"] for row in frontier),
        reverse=True,
    )


def test_brute_force_flow_receives_specialist_capabilities() -> None:
    contract = proof_lane_contract("brute_force")

    assert contract["candidate_tools"][0] == "hydra_wordlist_brute"
    assert "web_login_form" in contract["candidate_tools"]
    assert "bounded repeated credential attempts" in contract["evidence_shape"]
