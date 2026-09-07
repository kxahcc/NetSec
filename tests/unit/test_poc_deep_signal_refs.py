from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
for sub in ("packages/contracts", "services/agent-framework", "services/web-intel-agent", "services/skill-service", "services/knowledge-service", "services/api"):
    sys.path.insert(0, str(ROOT / sub))

from netsec_control_plane.app_helpers import _derive_poc_and_deep_refs_from_signals  # noqa: E402


def _env(summary, command):
    return {
        "tool_id": "kali_bash_exec",
        "command": command,
        "summary": summary,
        "request_arguments": {"url": "http://x/commandi/?ip=127.0.0.1"},
        "evidence_refs": [{"evidence_id": "ev_cmd_1"}],
        "artifact_refs": [],
    }


def _ev(envelopes):
    return SimpleNamespace(
        event_id="e1", run_id="run-1",
        event_type="agent_runtime.tool_loop_turn_recorded",
        payload={"tool_result_envelopes": envelopes},
    )


def test_command_signal_feeds_poc_and_deep_refs():
    events = (_ev([_env("uid=33(www-data) gid=33(www-data)", "curl http://x/commandi/?ip=127.0.0.1")]),)
    poc, command, l4, l5 = _derive_poc_and_deep_refs_from_signals(events, "run-1")
    assert len(poc) >= 1
    assert len(command) >= 1
    assert len(l4) >= 1
    assert len(l5) >= 1
