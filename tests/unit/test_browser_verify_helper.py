from __future__ import annotations

import base64
import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "web-intel-agent"))

from netsec_web_intel_agent.browser_verify import (  # noqa: E402
    _assertion_has_payload_marker,
    _browser_action_failure_details,
    _browser_execution_observed,
    _client_side_execution_observed,
    _cookie_security_readings,
    _session_cookie_script_access,
    _cookie_jar_payload,
    _load_cookie_jar,
    _normalize_browser_script,
    _value_entropy_bits,
    _write_cookie_jar,
)


def test_client_side_execution_needs_a_page_emitted_event() -> None:
    assert _client_side_execution_observed([], []) is False
    assert _client_side_execution_observed([{"type": "beforeunload"}], []) is False
    assert _client_side_execution_observed([{"type": "alert"}], []) is True
    assert _client_side_execution_observed(
        [], [{"message": "ReferenceError: marker", "trigger": "click"}]
    ) is True
    assert _client_side_execution_observed(
        [], [{"message": "ReferenceError: unrelated", "trigger": "page_load"}]
    ) is False
    assert _client_side_execution_observed(
        [{"type": "alert", "trigger": "evaluate"}],
        [{"message": "ReferenceError: verifier", "trigger": "evaluate"}],
    ) is False


def test_satisfied_target_state_assertion_is_execution_evidence() -> None:
    assert _browser_execution_observed([], [], []) is False
    assert _browser_execution_observed(
        [{"script": "document.title === 'DOMXSS_MARKER'"}],
        [],
        [],
    ) is True
    assert _browser_execution_observed(
        [{"script": "document.scripts.length > 0"}],
        [],
        [],
    ) is False
    assert _browser_execution_observed(
        [{"script": "document.cookie.includes('PHPSESSID')"}],
        [],
        [],
        session_cookie_names={"PHPSESSID"},
    ) is False
    assert _browser_execution_observed(
        [
            {
                "script": (
                    "document.cookie.includes('PHPSESSID') && "
                    "document.title === 'XSSMARK'"
                )
            }
        ],
        [],
        [],
        session_cookie_names={"PHPSESSID"},
    ) is True


def test_browser_assertion_requires_a_concrete_marker() -> None:
    assert _assertion_has_payload_marker("document.scripts.length > 0") is False
    assert _assertion_has_payload_marker("document.title === 'XSSMARK'") is True
    assert _assertion_has_payload_marker("document.title === ''") is False


def test_concise_expect_and_direct_action_forms_are_normalized() -> None:
    assert _normalize_browser_script(
        {"expect": "document.title === 'MARKER'"}
    ) == {
        "actions": [
            {"kind": "expect", "script": "document.title === 'MARKER'"}
        ]
    }


def test_browser_action_failure_points_to_the_actual_form_field_case() -> None:
    details = _browser_action_failure_details(
        {"kind": "fill", "selector": "[name='txtname']", "_action_index": 0},
        TimeoutError("Page.fill: Timeout 30000ms exceeded"),
        [
            {
                "action": "/vulnerabilities/xss_s/",
                "method": "POST",
                "fields": [
                    {"name": "txtName", "type": "text"},
                    {"name": "mtxMessage", "type": "textarea"},
                ],
            }
        ],
    )

    assert details["failure_stage"] == "browser_action"
    assert details["requested_field_name"] == "txtname"
    assert details["suggested_selectors"] == ['[name="txtName" i]']
    assert details["available_fields"][0]["name"] == "txtName"
    assert _normalize_browser_script(
        {"kind": "expect", "script": "document.title === 'MARKER'"}
    ) == {
        "actions": [
            {"kind": "expect", "script": "document.title === 'MARKER'"}
        ]
    }
    assert _normalize_browser_script(
        {
            "actions": [
                {"kind": "fill", "selector": "[name='comment']", "value": "MARKER"},
                {"kind": "click", "selector": "#submit-comment"},
            ],
            "expect": "document.title.includes('MARKER')",
        }
    ) == {
        "actions": [
            {"kind": "fill", "selector": "[name='comment']", "value": "MARKER"},
            {"kind": "click", "selector": "#submit-comment"},
            {"kind": "expect", "script": "document.title.includes('MARKER')"},
        ],
        "expect": "document.title.includes('MARKER')",
    }


def test_json_string_browser_actions_execute_fill_and_click_end_to_end() -> None:
    marker = "BROWSER_ACTION_MARKER_7C"
    html = """<!doctype html>
<html><body>
<form>
  <input name="comment">
  <button id="submit-comment" type="button"
    onclick="document.title=document.querySelector('[name=comment]').value">Submit</button>
</form>
</body></html>"""
    url = "data:text/html;base64," + base64.b64encode(html.encode()).decode()
    actions = {
        "actions": [
            {"kind": "fill", "selector": "[name='comment']", "value": marker},
            {"kind": "click", "selector": "#submit-comment"},
            {
                "kind": "expect",
                "script": f"document.title.includes('{marker}')",
            },
        ]
    }
    helper = (
        Path(__file__).resolve().parents[2]
        / "services"
        / "web-intel-agent"
        / "netsec_web_intel_agent"
        / "browser_verify.py"
    )
    completed = subprocess.run(
        [
            sys.executable,
            str(helper),
            "--url",
            url,
            "--script",
            json.dumps(json.dumps(actions)),
        ],
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
    )

    assert completed.returncode == 0, completed.stderr or completed.stdout
    result = json.loads(completed.stdout)
    assert result["ok"] is True, result.get("error")
    assert result["execution_observed"] is True
    assert result["title"] == marker
    assert any(
        row.get("kind") == "expect" and row.get("satisfied") is True
        for row in result["evaluations"]
    )


def test_cookie_jar_roundtrip_keeps_full_cookies(tmp_path: Path) -> None:
    cookies = [
        {"name": "session", "value": "abc", "domain": "portal.example.test", "path": "/"},
        {"name": "csrf", "value": "xyz", "domain": "portal.example.test", "path": "/"},
    ]
    path = str(tmp_path / "jar.json")
    written = _write_cookie_jar(path, cookies)
    assert written == path
    loaded = _load_cookie_jar(path, "https://portal.example.test/login")
    assert loaded == cookies


def test_cookie_jar_resolves_agent_relative_run_path(
    tmp_path: Path,
    monkeypatch,
) -> None:
    jar = tmp_path / "artifacts" / "runs" / "run-1" / "artifacts" / "session.json"
    jar.parent.mkdir(parents=True)
    jar.write_text(
        '{"session": "run-cookie"}',
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)

    loaded = _load_cookie_jar("artifacts/session.json", "https://portal.example.test/")

    assert loaded == [
        {
            "name": "session",
            "value": "run-cookie",
            "domain": "portal.example.test",
            "path": "/",
        }
    ]


def test_load_cookie_jar_accepts_legacy_flat_map(tmp_path: Path) -> None:
    path = tmp_path / "legacy.json"
    path.write_text('{"session": "legacy-abc"}', encoding="utf-8")
    loaded = _load_cookie_jar(str(path), "https://portal.example.test/")
    assert loaded == [
        {"name": "session", "value": "legacy-abc", "domain": "portal.example.test", "path": "/"}
    ]


def test_load_cookie_jar_missing_or_invalid_returns_empty(tmp_path: Path) -> None:
    assert _load_cookie_jar(str(tmp_path / "missing.json"), "https://portal.example.test/") == []
    invalid = tmp_path / "invalid.json"
    invalid.write_text("not json", encoding="utf-8")
    assert _load_cookie_jar(str(invalid), "https://portal.example.test/") == []


def test_cookie_jar_payload_contains_map_and_full_cookies() -> None:
    payload = _cookie_jar_payload(
        [{"name": "a", "value": "1", "domain": "x.test", "path": "/"}]
    )
    assert payload["map"] == {"a": "1"}
    assert payload["cookies"] == [{"name": "a", "value": "1", "domain": "x.test", "path": "/"}]


def test_session_readings_expose_entropy_and_cookie_flags_without_verdict() -> None:
    assert _value_entropy_bits("") == 0.0
    assert _value_entropy_bits("aaaaaaaa") == 0.0
    assert _value_entropy_bits("abcd") == 8.0

    readings = _cookie_security_readings(
        [
            {
                "name": "PHPSESSID",
                "value": "aaaaaaaa",
                "domain": "portal.example.test",
                "path": "/",
                "secure": False,
                "httpOnly": False,
                "sameSite": "Lax",
                "expires": 123.0,
            },
            {
                "name": "theme",
                "value": "dark",
                "domain": "portal.example.test",
                "path": "/",
                "secure": True,
                "httpOnly": True,
                "sameSite": "Strict",
            },
        ]
    )

    session = readings[0]
    assert session["session_like"] is True
    assert session["value_length"] == 8
    assert session["unique_char_count"] == 1
    assert session["entropy_bits"] == 0.0
    assert session["secure"] is False
    assert session["http_only"] is False
    assert session["same_site"] == "Lax"
    assert readings[1]["session_like"] is False
    assert "value" not in session


def test_session_cookie_script_access_requires_a_target_session_readback() -> None:
    readings = _cookie_security_readings(
        [
            {
                "name": "PHPSESSID",
                "value": "aB9xY2kLm4NpQ7rS",
                "domain": "portal.example.test",
                "path": "/",
                "secure": False,
                "httpOnly": False,
                "sameSite": "Lax",
            },
            {
                "name": "theme",
                "value": "dark",
                "domain": "portal.example.test",
                "path": "/",
            },
        ]
    )

    direct = _session_cookie_script_access(
        [
            {
                "kind": "evaluate",
                "script": "document.cookie",
                "result": "PHPSESSID=aB9xY2kLm4NpQ7rS; theme=dark",
            }
        ],
        readings,
    )
    assertion = _session_cookie_script_access(
        [
            {
                "kind": "expect",
                "script": "document.cookie.includes('PHPSESSID')",
                "result": "True",
                "satisfied": True,
            }
        ],
        readings,
    )
    automatic = _session_cookie_script_access(
        [],
        readings,
        document_cookie_value="PHPSESSID=aB9xY2kLm4NpQ7rS; theme=dark",
    )
    unrelated = _session_cookie_script_access(
        [
            {
                "kind": "evaluate",
                "script": "document.cookie",
                "result": "theme=dark",
            }
        ],
        readings,
    )

    assert direct == {
        "observed": True,
        "cookie_names": ["PHPSESSID"],
        "observation_kinds": ["evaluate"],
    }
    assert assertion["observed"] is True
    assert assertion["cookie_names"] == ["PHPSESSID"]
    assert automatic == {
        "observed": True,
        "cookie_names": ["PHPSESSID"],
        "observation_kinds": ["automatic_document_cookie"],
    }
    assert unrelated["observed"] is False
