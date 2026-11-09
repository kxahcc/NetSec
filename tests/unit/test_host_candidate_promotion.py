from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))

from netsec_agent_framework.host_target_loop import (  # noqa: E402
    HostTargetLoopState,
    _promote_evidence_backed_hypotheses,
)


def _state() -> HostTargetLoopState:
    return HostTargetLoopState(
        engagement_id="eng-browser-promotion",
        host_run_id="run-browser-promotion",
        target="http://target.test/",
        risk_mode="open_mode",
    )


def _browser_result(*, trigger: str = "action:1:click") -> dict:
    return {
        "call_id": "call-browser-xss",
        "tool_id": "browser_verify",
        "status": "success",
        "summary": "browser verification completed",
        "evidence_refs": ["ev_browser_xss"],
        "request_arguments": {
            "url": "http://target.test/search?name=MARKER",
            "method": "GET",
            "script": {
                "actions": [
                    {"kind": "fill", "selector": "#name", "value": "MARKER"},
                    {"kind": "click", "selector": "#submit"},
                ]
            },
        },
        "payload": {
            "execution_observed": True,
            "dialogs": [
                {
                    "type": "alert",
                    "message": "MARKER",
                    "trigger": trigger,
                }
            ],
        },
    }


def test_browser_execution_creates_an_xss_candidate_for_independent_judgement() -> None:
    state = _state()

    promoted = _promote_evidence_backed_hypotheses(state, (_browser_result(),))

    xss = [row for row in promoted if row.get("claim_class") == "xss"]
    assert len(xss) == 1
    assert xss[0]["source_kind"] == "platform_evidence_promotion"
    assert xss[0]["parameter"] == "name"
    assert xss[0]["evidence_refs"] == ["ev_browser_xss"]
    assert f"obligation:hypothesis:{xss[0]['id']}" in state.obligations


def test_verifier_injected_evaluate_dialog_does_not_promote_xss() -> None:
    state = _state()

    promoted = _promote_evidence_backed_hypotheses(
        state,
        (_browser_result(trigger="action:1:evaluate"),),
    )

    assert not [row for row in promoted if row.get("claim_class") == "xss"]


def _http_result(url: str, body: str) -> dict:
    return {
        "call_id": "call-http-surface",
        "tool_id": "curl_http_probe",
        "status": "success",
        "summary": f"HTTP/1.1 200 OK\n{body}",
        "request_arguments": {"url": url, "method": "GET"},
        "evidence_refs": ["ev_http_surface"],
        "payload": {"body": body},
    }


def test_setup_surface_with_database_context_becomes_an_information_disclosure_candidate() -> None:
    state = _state()

    promoted = _promote_evidence_backed_hypotheses(
        state,
        (
            _http_result(
                "http://target.test/setup.php",
                "DVWA System Status\nDatabase Setup\nCreate / Reset Database\nSetup Check",
            ),
        ),
    )

    disclosure = [row for row in promoted if row.get("claim_class") == "info_disclosure"]
    assert len(disclosure) == 1
    assert "setup-surface-exposure" in disclosure[0]["id"]
    assert disclosure[0]["evidence_refs"] == ["ev_http_surface"]


def test_directory_listing_and_source_config_are_promoted_only_with_body_evidence() -> None:
    state = _state()
    promoted = _promote_evidence_backed_hypotheses(
        state,
        (
            _http_result(
                "http://target.test/uploads/",
                "<title>Index of /uploads</title><a href='probe.txt'>probe.txt</a>",
            ),
            _http_result(
                "http://target.test/config/config.inc.php.bak",
                "<?php\ndefine('DB_USER', 'dvwa');\ndefine('DB_PASSWORD', 'secret');",
            ),
            _http_result("http://target.test/about", "About this application"),
        ),
    )

    classes = {row["claim_class"] for row in promoted}
    assert classes == {"info_disclosure", "exposed_config"}
    assert not [row for row in promoted if row["target"].endswith("/about")]


def test_repeated_unthrottled_login_attempts_open_a_brute_force_candidate() -> None:
    result = {
        "tool_id": "web_login_form",
        "status": "success",
        "summary": "login workflow completed",
        "request_arguments": {"target": "http://target.test/login.php"},
        "evidence_refs": ["ev-login-workflow"],
        "payload": {
            "attempted": [
                {
                    "username": "operator",
                    "outcome": "failed",
                    "reason": "login_form_still_served",
                    "observations": {"page_signals": []},
                },
                {
                    "username": "admin",
                    "outcome": "failed",
                    "reason": "login_form_still_served",
                    "observations": {"page_signals": []},
                },
                {
                    "username": "guest",
                    "outcome": "failed",
                    "reason": "login_form_still_served",
                    "observations": {"page_signals": []},
                },
            ]
        },
    }

    promoted = _promote_evidence_backed_hypotheses(_state(), (result,))
    assert [row["claim_class"] for row in promoted] == ["brute_force"]

    result["payload"]["attempted"][2]["observations"] = {
        "http_status_is_throttle": True,
        "page_signals": [{"marker": "rate limit"}],
    }
    promoted = _promote_evidence_backed_hypotheses(_state(), (result,))
    assert not [row for row in promoted if row.get("claim_class") == "brute_force"]
