from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
for sub in ("packages/contracts", "services/agent-framework", "services/web-intel-agent", "services/skill-service", "services/knowledge-service", "services/api"):
    sys.path.insert(0, str(ROOT / sub))

from netsec_control_plane.app_helpers import _derive_web_existence_refs_from_tool_evidence  # noqa: E402


def _ev(event_id, tool_id, summary, run_id="run-1"):
    return SimpleNamespace(
        event_id=event_id,
        run_id=run_id,
        event_type="agent_runtime.tool_call_completed",
        payload={"tool_id": tool_id, "summary": summary},
    )


def test_302_redirect_to_login_is_existence_evidence():
    events = (
        _ev("e1", "curl_http_probe", "HTTP/1.1 302 Found ... Location: login.php"),
        _ev("e2", "curl_http_probe", "HTTP/1.1 404 Not Found"),
    )
    refs = _derive_web_existence_refs_from_tool_evidence(events, "run-1")
    assert any(r.startswith("web_existence:e1:") for r in refs)
    assert not any(r.startswith("web_existence:e2:") for r in refs)


def test_ffuf_status_200_is_existence_evidence():
    events = (_ev("e3", "ffuf_content_discovery", "brute [Status: 200, Size: 4430] captcha [Status: 200]"),)
    refs = _derive_web_existence_refs_from_tool_evidence(events, "run-1")
    assert any(r.startswith("web_existence:e3:") for r in refs)


def test_non_http_tools_are_ignored():
    events = (_ev("e4", "resource_read", "some content 200"),)
    refs = _derive_web_existence_refs_from_tool_evidence(events, "run-1")
    assert refs == ()


def test_other_run_ids_are_ignored():
    events = (_ev("e5", "curl_http_probe", "HTTP/1.1 200 OK", run_id="run-other"),)
    refs = _derive_web_existence_refs_from_tool_evidence(events, "run-1")
    assert refs == ()
