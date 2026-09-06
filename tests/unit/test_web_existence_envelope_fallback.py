from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
for sub in ("packages/contracts", "services/agent-framework", "services/web-intel-agent", "services/skill-service", "services/knowledge-service", "services/api"):
    sys.path.insert(0, str(ROOT / sub))

from netsec_control_plane.app_helpers import _derive_web_existence_refs_from_tool_evidence  # noqa: E402


def _envelope_ev(event_id, envelopes, run_id="run-1"):
    return SimpleNamespace(
        event_id=event_id, run_id=run_id,
        event_type="agent_runtime.tool_loop_turn_recorded",
        payload={"tool_result_envelopes": envelopes},
    )


def test_envelope_http_200_derives_existence_ref():
    env = {"tool_id": "curl_http_probe", "summary": "HTTP/1.1 200 OK ..."}
    refs = _derive_web_existence_refs_from_tool_evidence((_envelope_ev("e1", [env]),), "run-1")
    assert any("web_existence:e1:curl_http_probe:200" in r for r in refs)


def test_httpx_probe_tool_id_is_recognized():
    env = {"tool_id": "httpx_probe", "summary": "HTTP/1.1 200 OK ..."}
    refs = _derive_web_existence_refs_from_tool_evidence((_envelope_ev("e2", [env]),), "run-1")
    assert any("web_existence:e2:httpx_probe:200" in r for r in refs)
