from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "api"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))

from netsec_agent_framework.legacy_host_stage_graph import (  # noqa: E402
    _route_after_web_access,
    build_host_pentest_graph_spec,
)
from netsec_control_plane.runner_helpers import (  # noqa: E402
    _normalize_final_agent_response,
    _structured_refs_from_response,
)


def test_authenticated_credentials_route_to_hypothesis_generation() -> None:
    assert (
        _route_after_web_access(
            {
                "status": "completed",
                "credential_accepted_refs": ["ev-login"],
                "authenticated_surface_refs": ["authenticated_surface:sqli"],
            }
        )
        == "authenticated_surface_ready"
    )


def test_pre_authentication_candidates_can_remain_on_poc_path() -> None:
    assert (
        _route_after_web_access(
            {
                "status": "completed",
                "attack_channels": [{"finding_id": "finding-config"}],
                "web_access_refs": ["web_access:config"],
            }
        )
        == "candidate_validated"
    )


def test_graph_has_authenticated_surface_edge() -> None:
    graph = build_host_pentest_graph_spec()
    assert any(
        edge.source == "web_access_validation"
        and edge.target == "l2_hypothesis_generation"
        and edge.condition == "authenticated_surface_ready"
        for edge in graph.edges
    )


def test_credential_acceptance_without_surface_cannot_complete() -> None:
    parsed = {
        "status": "completed",
        "summary": "Default credentials accepted.",
        "credential_accepted_refs": ["ev-login"],
        "web_access_refs": ["web_access:login"],
        "l3_candidate_refs": ["candidate:default-creds"],
        "channel_verdicts": [
            {
                "channel_finding_id": "candidate:default-creds",
                "verdict": "confirmed",
                "reason": "302 to index.php with session cookie",
                "evidence_ref": "ev-login",
                "shape": "credential_accepted",
            }
        ],
    }

    refs = _structured_refs_from_response(
        parsed,
        envelope={"node_id": "web_access_validation"},
        task={"metadata": {"host_stage_node": "web_access_validation"}},
    )
    assert tuple(refs["credential_accepted_refs"]) == ("ev-login",)

    normalized = _normalize_final_agent_response(
        parsed,
        message={"role": "assistant", "content": "{}"},
        envelope={"node_id": "web_access_validation", "response_language": "en-US"},
        task={"worker_kind": "host_pentest", "metadata": {"host_stage_node": "web_access_validation"}},
    )
    assert normalized["status"] == "deferred"
    assert normalized["blocker"] == "authenticated_surface_refs_missing"


def test_existence_verdict_does_not_mint_access_proof() -> None:
    parsed = {
        "status": "completed",
        "summary": "The login endpoint is reachable.",
        "channel_verdicts": [
            {
                "channel_finding_id": "candidate:login",
                "verdict": "confirmed",
                "reason": "GET /login.php returned 200",
                "evidence_ref": "ev-reachability",
            }
        ],
    }

    refs = _structured_refs_from_response(
        parsed,
        envelope={"node_id": "web_existence_validation"},
        task={"metadata": {"host_stage_node": "web_existence_validation"}},
    )

    assert tuple(refs["web_existence_refs"]) == ("ev-reachability",)
    assert tuple(refs.get("web_access_refs", ())) == ()


def test_access_node_cannot_complete_with_unresolved_auth_channel() -> None:
    parsed = {
        "status": "completed",
        "summary": "The login form exists, but no session was established.",
        "channel_verdicts": [
            {
                "obligation_id": "obligation:web:endpoint:http://target.test/login.php::::auth",
                "verdict": "unresolved",
                "reason": "The login form exists but no credential attempt was made.",
                "evidence_ref": "ev-login-form",
                "attempted_alternatives": ["GET /login.php"],
                "repair_actions": ["establish a recorded browser session"],
            }
        ],
    }

    normalized = _normalize_final_agent_response(
        parsed,
        message={"role": "assistant", "content": "{}"},
        envelope={
            "node_id": "web_access_validation",
            "response_language": "en-US",
            "context_refs": {
                "attack_channels": [
                    {
                        "channel_id": "obligation:web:endpoint:http://target.test/login.php::::auth",
                        "finding_id": "candidate:login",
                        "category": "auth",
                        "channel_type": "login_form",
                        "url": "http://target.test/login.php",
                    }
                ]
            },
        },
        task={
            "worker_kind": "host_pentest",
            "metadata": {"host_stage_node": "web_access_validation"},
        },
    )

    assert normalized["status"] == "deferred"
    assert normalized["blocker"] == "web_auth_session_not_resolved"


def test_credential_flag_inside_l3_candidate_routes_to_surface_enumeration() -> None:
    parsed = {
        "status": "completed",
        "summary": "Default credentials accepted.",
        "l3_candidate_refs": [
            {
                "id": "candidate:default-credentials",
                "channel_ref": "channel:login",
                "class": "auth",
                "url": "http://target.test/login.php",
                "method": "POST",
                "parameter": "username/password",
                "evidence_ref": "ev-login",
                "credential_accepted": True,
            }
        ],
        "channel_verdicts": [
            {
                "channel_finding_id": "candidate:default-credentials",
                "verdict": "confirmed",
                "reason": "login redirected to the authenticated index",
                "evidence_ref": "ev-login",
            }
        ],
    }

    refs = _structured_refs_from_response(
        parsed,
        envelope={"node_id": "web_access_validation"},
        task={"metadata": {"host_stage_node": "web_access_validation"}},
    )
    normalized = _normalize_final_agent_response(
        parsed,
        message={"role": "assistant", "content": "{}"},
        envelope={"node_id": "web_access_validation", "response_language": "en-US"},
        task={"worker_kind": "host_pentest", "metadata": {"host_stage_node": "web_access_validation"}},
    )

    assert tuple(refs["credential_accepted_refs"]) == ("ev-login",)
    assert normalized["status"] == "deferred"
    assert normalized["blocker"] == "authenticated_surface_refs_missing"
