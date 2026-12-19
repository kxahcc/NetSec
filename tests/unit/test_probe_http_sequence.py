"""Guards for the generic multi-step probe primitive.

Classes whose confirmation needs more than one read-only marker (stored XSS
write-then-read-back, CSRF no-token state change, brute-force failure counting,
upload read-back) are data entries declaring steps and assertions. The executor
implements the primitive once, so adding a class never means adding a code path.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))

from netsec_control_plane import capability_probe_executor as executor  # noqa: E402
from netsec_control_plane.probe_spec_registry import probe_spec_execution_mode  # noqa: E402

TOKEN = "NSTOKEN123"


def _spec() -> dict:
    return {
        "executor": {
            "kind": "http_sequence",
            "allow_write": True,
            "requires": ["readback"],
            "steps": [
                {"method": "POST", "url": "{channel_url}/comment", "body": {"text": TOKEN}},
                {"method": "GET", "url": "{channel_url}/comment"},
            ],
            "assertions": [{"step": 2, "op": "contains", "value": TOKEN}],
        }
    }


def test_http_sequence_is_recognised_as_a_data_declared_execution_mode() -> None:
    assert probe_spec_execution_mode({"executor": {"kind": "http_sequence"}}, spec_key="custom") == (
        "http_sequence"
    )
    # An unknown kind still degrades to guidance, never to "callable by accident".
    assert probe_spec_execution_mode({"executor": {"kind": "shell"}}, spec_key="custom") == "guidance_only"


def test_http_sequence_confirms_write_then_readback(monkeypatch) -> None:
    def fake_request(url, *, data=None, method=None, cookie_jar=None, timeout=15.0):
        if str(method or "").upper() == "POST":
            return 200, {}, [], "<html>stored</html>"
        return 200, {}, [], f"<html>{TOKEN}</html>"

    monkeypatch.setattr(executor, "_http_request", fake_request)
    outcome = executor.probe_http_sequence("stored_xss", "http://target/app", _spec())

    assert outcome.ok is True
    assert "STORED_XSS_CONFIRMED" in outcome.markers


def test_http_sequence_fails_when_the_marker_never_comes_back(monkeypatch) -> None:
    def fake_request(url, *, data=None, method=None, cookie_jar=None, timeout=15.0):
        return 200, {}, [], "<html>nothing persisted here</html>"

    monkeypatch.setattr(executor, "_http_request", fake_request)
    outcome = executor.probe_http_sequence("stored_xss", "http://target/app", _spec())

    assert outcome.ok is False
    assert outcome.markers == []


def test_http_sequence_asserts_on_response_headers(monkeypatch) -> None:
    """A missing Content-Security-Policy never shows up in the body, so header
    assertions are the only way that class can be confirmed or refuted."""

    def fake_request(url, *, data=None, method=None, cookie_jar=None, timeout=15.0):
        return 200, {"content-type": "text/html"}, [], "<html><script>alert(1)</script></html>"

    monkeypatch.setattr(executor, "_http_request", fake_request)
    missing = executor.probe_http_sequence(
        "csp_missing",
        "http://target/app",
        {
            "executor": {
                "kind": "http_sequence",
                "steps": [{"method": "GET", "url": "{channel_url}"}],
                "assertions": [
                    {"step": 1, "source": "header", "name": "content-security-policy", "op": "absent"},
                    {"step": 1, "op": "contains", "value": "<script>"},
                ],
            }
        },
    )
    assert missing.ok is True
    assert "CSP_MISSING_CONFIRMED" in missing.markers

    def fake_with_header(url, *, data=None, method=None, cookie_jar=None, timeout=15.0):
        return 200, {"content-security-policy": "default-src 'self'"}, [], "<html></html>"

    monkeypatch.setattr(executor, "_http_request", fake_with_header)
    present = executor.probe_http_sequence(
        "csp_missing",
        "http://target/app",
        {
            "executor": {
                "kind": "http_sequence",
                "steps": [{"method": "GET", "url": "{channel_url}"}],
                "assertions": [
                    {"step": 1, "source": "header", "name": "content-security-policy", "op": "absent"}
                ],
            }
        },
    )
    assert present.ok is False


def test_http_sequence_refuses_a_write_without_allow_write() -> None:
    spec = _spec()
    spec["executor"].pop("allow_write")

    outcome = executor.probe_http_sequence("stored_xss", "http://target/app", spec)

    assert outcome.ok is False
    assert "allow_write" in outcome.summary


def test_http_sequence_requires_a_readback_step_when_declared() -> None:
    spec = _spec()
    spec["executor"]["steps"] = [{"method": "POST", "url": "{channel_url}"}]

    outcome = executor.probe_http_sequence("stored_xss", "http://target/app", spec)

    assert outcome.ok is False
    assert "readback" in outcome.summary


def test_http_sequence_rejects_an_unsupported_method() -> None:
    spec = _spec()
    spec["executor"]["steps"] = [{"method": "DELETE", "url": "{channel_url}"}]

    outcome = executor.probe_http_sequence("stored_xss", "http://target/app", spec)

    assert outcome.ok is False
    assert "unsupported method" in outcome.summary


def _proposal(executor: dict) -> dict:
    return {
        "class": "custom_sequence_probe",
        "category": "xss",
        "cwe": "CWE-79",
        "probe_template": "Store the marker, then read the page back.",
        "verdict_markers": ["CUSTOM_SEQUENCE_PROBE_CONFIRMED"],
        "url_hint": ["comment"],
        "executor": executor,
    }


def test_proposal_validation_accepts_a_read_only_sequence() -> None:
    """A GET/HEAD-only sequence is as safe as an http_marker and can be approved."""

    from netsec_control_plane.probe_spec_registry import validate_proposed_spec

    errors = validate_proposed_spec(
        _proposal(
            {
                "kind": "http_sequence",
                "steps": [{"method": "GET", "url": "{channel_url}"}],
                "assertions": [{"step": 1, "op": "contains", "value": "ok"}],
            }
        )
    )
    assert errors == []


def test_proposal_validation_requires_explicit_write_authorisation() -> None:
    """A sequence that performs a write must be authorised as one, otherwise the
    approval step would silently bless an unlabelled state change."""

    from netsec_control_plane.probe_spec_registry import validate_proposed_spec

    executor_spec = {
        "kind": "http_sequence",
        "requires": ["readback"],
        "steps": [
            {"method": "POST", "url": "{channel_url}", "body": {"text": TOKEN}},
            {"method": "GET", "url": "{channel_url}"},
        ],
        "assertions": [{"step": 2, "op": "contains", "value": TOKEN}],
    }
    without_auth = validate_proposed_spec(_proposal(dict(executor_spec)))
    assert any("allow_write" in error for error in without_auth)

    authorised = validate_proposed_spec(_proposal({**executor_spec, "allow_write": True}))
    assert authorised == []


def test_proposal_validation_rejects_a_write_without_a_readback() -> None:
    from netsec_control_plane.probe_spec_registry import validate_proposed_spec

    errors = validate_proposed_spec(
        _proposal(
            {
                "kind": "http_sequence",
                "allow_write": True,
                "requires": ["readback"],
                "steps": [{"method": "POST", "url": "{channel_url}"}],
                "assertions": [{"step": 1, "op": "status", "value": 200}],
            }
        )
    )
    assert any("readback" in error for error in errors)


def test_a_page_level_spec_discovers_pages_without_keyword_hints() -> None:
    """A page-level check (missing header, inline script) has no name to guess at,
    so it targets the pages the run actually observed. ``url_hint`` used to be
    mandatory, which forced authors to invent path keywords."""

    from netsec_control_plane.capability_probe_executor import discover_spec_urls

    events = [
        {
            "payload": {
                "tool_result_envelopes": [
                    {"summary": "fetched http://t/app/index.php and http://t/static/app.js"},
                ]
            }
        }
    ]
    urls = discover_spec_urls(events, "csp_missing", {"url_source": "observed_pages"})

    assert "http://t/app/index.php" in urls
    # A bundle is not a page: it has no response-headers check to make.
    assert "http://t/static/app.js" not in urls


def test_a_request_template_is_not_a_target_the_run_observed() -> None:
    """r17s (2026-09-16): ``http://<target>/FUZZ`` became a channel and was probed.

    A fuzzer's command line carries a ``FUZZ`` placeholder; scanning event JSON
    for URLs harvests the *template*, which is not an endpoint the run ever saw.
    The marker set is a tool convention (ffuf/wfuzz/templates), never target
    knowledge, so a generic URL is unaffected.
    """

    from netsec_control_plane.capability_probe_executor import (
        discover_class_urls,
        discover_spec_urls,
    )

    events = [
        {
            "payload": {
                "tool_result_envelopes": [
                    {
                        "summary": (
                            "ffuf -u http://t/FUZZ -w words.txt ; "
                            "also fetched http://t/index.php and "
                            "http://t/{{page}}"
                        )
                    },
                ]
            }
        }
    ]

    pages = discover_spec_urls(events, "csp_missing", {"url_source": "observed_pages"})
    assert "http://t/index.php" in pages, "a real observed page still qualifies"
    assert "http://t/FUZZ" not in pages
    assert "http://t/{{page}}" not in pages
    assert "http://t/FUZZ" not in discover_class_urls(events, "setup_unauth")


def test_a_page_level_spec_may_omit_url_hint_at_approval() -> None:
    from netsec_control_plane.probe_spec_registry import validate_proposed_spec

    proposal = _proposal(
        {
            "kind": "http_sequence",
            "steps": [{"method": "GET", "url": "{channel_url}"}],
            "assertions": [
                {"step": 1, "source": "header", "name": "content-security-policy", "op": "absent"}
            ],
        }
    )
    proposal["url_hint"] = []
    proposal["url_source"] = "observed_pages"

    assert validate_proposed_spec(proposal) == []
