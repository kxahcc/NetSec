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
