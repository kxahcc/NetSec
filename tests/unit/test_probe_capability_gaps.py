# -*- coding: utf-8 -*-
"""Regression tests for the three class-capability gaps fixed on 2026-08-22.

weak_session / dom_xss / setup_unauth must be discoverable as channels,
render probe guidance, and confirm from bounded probe output through the
deterministic completion layer. No target-specific branches are allowed.
"""
import re

from netsec_control_plane.agent_worker_runner import _proof_channel_module_key
from netsec_control_plane.app_helpers import _observed_path_module, _probe_class_hints
from netsec_control_plane.evidence_signals import (
    _MODULE_KEYWORD_HINTS,
    _module_key,
    collect_signal_findings,
)
from netsec_control_plane.probe_specs import CLASS_PROBE_SPECS


class _FakeEvent:
    def __init__(self, payload):
        self.payload = payload


def _envelope_event(envelopes):
    return [_FakeEvent({"tool_result_envelopes": envelopes})]


def _env(summary, command, tool_id):
    return {
        "tool_id": tool_id,
        "command": command,
        "summary": summary,
        "request_arguments": {},
        "evidence_refs": [{"evidence_id": "ev_reg_1"}],
        "artifact_refs": [],
    }


def test_weak_id_path_maps_to_weak_session_channel():
    """A weak-identifier module classifies from generic vocabulary: the table must
    recognise "<framework>/weak_id/" without naming that framework."""

    assert _observed_path_module("/vulnerabilities/weak_id/") == ("weak_session", "weak_session")
    assert _observed_path_module("/vulnerabilities/weak_session_ids/") == (
        "weak_session",
        "weak_session",
    )


def test_weak_id_module_keys_are_canonicalized():
    assert _proof_channel_module_key("candidate:module-href-weak_id") == "weak_session"
    assert _module_key("weak_id") == "weak_session"
    assert _proof_channel_module_key("candidate:module-href-weak-id") == "weak_session"


def test_artifact_keyword_hints_cover_three_classes():
    for kw in ("setup", "install", "dom", "weak_id"):
        assert kw in _MODULE_KEYWORD_HINTS


def test_probe_class_hints_render_from_channels():
    hints = _probe_class_hints([
            {"title": "/vulnerabilities/weak_id/", "url": "http://x/weak_id/"},
            {"title": "/app/dom-xss/", "url": "http://x/dom-xss/"},
            {"title": "setup", "url": "http://x/setup.php"},
        ])
    assert "weak_session" in hints and "WEAK_SESSION_CONFIRMED" in hints
    assert "dom_xss" in hints and "DOM_XSS_CONFIRMED" in hints
    assert "setup_unauth" in hints and "SETUP_UNAUTH_CONFIRMED" in hints


def test_setup_unauth_confirmed_from_probe_output():
    env = _env(
        "HTTP/1.1 200 OK\nDate: ...\n<html>Setup ... Create / Reset Database</html>",
        "curl -i -sS -L --max-time 15 http://192.168.78.1:9100/setup.php",
        "curl_http_probe",
    )
    found = collect_signal_findings(_envelope_event([env]))
    signals = {f["signal"] for f in found}
    assert "setup_unauth" in signals


def test_signal_findings_expose_report_canonical_ref_keys():
    env = _env(
        "HTTP/1.1 200 OK\nSetup ... Create / Reset Database",
        "curl -i -sS -L http://192.168.78.1:9100/setup.php",
        "curl_http_probe",
    )
    found = collect_signal_findings(_envelope_event([env]))
    assert found
    finding = found[0]
    assert "evidence_refs" in finding and finding["evidence_refs"]
    # Readback hits are candidates now: the evidence reference is present (the
    # judge needs it) but nothing self-promotes to a proof.
    assert "proof_refs" in finding and finding["proof_refs"] == []
    assert finding["status"] == "candidate"
    assert finding["verified"] is False
    assert finding["promotion"] == "evidence_judge"
    assert "evidence_ids" not in finding
    assert "host_proof_refs" not in finding


def test_weak_session_confirmed_from_verdict_marker():
    env = _env(
        "session_ids=100,101,102,103,104 WEAK_SESSION_SEQUENTIAL=1",
        "curl -b jar http://192.168.78.1:9100/vulnerabilities/weak_id/",
        "kali_bash_exec",
    )
    found = collect_signal_findings(_envelope_event([env]))
    signals = {f["signal"] for f in found}
    assert "weak_session" in signals


def test_dom_xss_confirmed_from_verdict_marker():
    env = _env(
        "payload executed in DOM sink DOM_SINK_EXECUTED=1",
        "browser_verify --url http://192.168.78.1:9100/vulnerabilities/xss_d/#<script>alert(1)</script>",
        "browser_verify",
    )
    found = collect_signal_findings(_envelope_event([env]))
    signals = {f["signal"] for f in found}
    assert "dom_xss" in signals


def test_dom_probe_template_requires_authenticated_session():
    template = CLASS_PROBE_SPECS["dom_xss"]["probe_template"]
    assert "cookie" in template.lower() or "session" in template.lower()
    assert "browser_verify" in template


def test_sqli_row_readback_confirms_from_union_output():
    from netsec_control_plane.evidence_signals import collect_signal_findings

    class _Ev:
        payload = {
            "tool_result_envelopes": [
                {
                    "tool_id": "kali_bash_exec",
                    "command": "curl .../sqli/?id=1 UNION SELECT user,password FROM users-- -",
                    "summary": "First name: admin\nSurname: 5f4dcc3b5aa765d61d8327deb882cf99\nFirst name: gordonb\nSurname: e99a18c428cb38d5f260853678922e03",
                    "request_arguments": {"url": "http://x/sqli/?id=1"},
                    "evidence_refs": [{"evidence_id": "ev_sqli_1"}],
                    "artifact_refs": [],
                }
            ]
        }

    found = collect_signal_findings((_Ev(),))
    assert any(f["signal"] == "sqli" for f in found)


def test_sqli_row_readback_verdict_marker_confirms():
    from netsec_control_plane.evidence_signals import collect_signal_findings

    class _Ev:
        payload = {
            "tool_result_envelopes": [
                {
                    "tool_id": "kali_bash_exec",
                    "command": "curl http://x/sqli/?id=1",
                    "summary": "SQLI_ROW_READBACK_CONFIRMED rows=2",
                    "request_arguments": {"url": "http://x/sqli/?id=1"},
                    "evidence_refs": [{"evidence_id": "ev_sqli_2"}],
                    "artifact_refs": [],
                }
            ]
        }

    found = collect_signal_findings((_Ev(),))
    assert any(f["signal"] == "sqli" for f in found)


def test_setup_unauth_not_misclassified_as_auth():
    from netsec_control_plane.agent_worker_runner import _proof_channel_module_key
    from netsec_control_plane.evidence_signals import _module_key
    assert _module_key("setup_unauth") == "setup_unauth"
    assert _module_key("setup") == "setup_unauth"
    assert _proof_channel_module_key("setup_unauth") == "setup_unauth"


def test_no_mangled_guidance_question_marks():
    for path in (
        "services/api/netsec_control_plane/app.py",
        "services/api/netsec_control_plane/agent_worker_runner.py",
    ):
        text = open(path, encoding="utf-8-sig").read()
        assert not re.search(r"[?]{6,}", text), path
    app_text = open("services/api/netsec_control_plane/app.py", encoding="utf-8-sig").read()
    assert "VERDICT" in app_text
