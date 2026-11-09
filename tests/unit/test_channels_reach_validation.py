"""Host handoff channels retain their proof-lane classification."""
from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "services" / "agent-framework"))
sys.path.insert(0, str(REPO_ROOT / "services" / "api"))

from netsec_control_plane.app_helpers import _host_stage_attack_channels  # noqa: E402


def test_l2_authentication_class_reaches_the_auth_proof_lane() -> None:
    order = {
        "id": "obligation:host:endpoint:/login.php::::unclassified",
        "category": "unclassified",
        "class": "authentication",
        "channel_url": "http://127.0.0.1:19100/login.php",
        "channel_type": "form",
        "method": "GET",
    }
    event = SimpleNamespace(
        event_type="agent_runtime.tool_loop_turn_recorded",
        run_id="host-auth-lane",
        evidence_refs=(),
        payload={"metadata": {"agent_work_orders": [order]}},
    )
    host_run = SimpleNamespace(
        engagement_id="eng-auth-lane",
        run_id="host-auth-lane",
        handoff=SimpleNamespace(
            hypotheses=(),
            asm_hypotheses=(),
            target=SimpleNamespace(url="http://127.0.0.1:19100/"),
            scope_snapshot=SimpleNamespace(lab_profile_ref=""),
        ),
    )
    store = SimpleNamespace(get_web_assessment=lambda engagement_id: None)

    channels = _host_stage_attack_channels(host_run, (event,), store=store)

    assert len(channels) == 1
    assert channels[0]["category"] == "auth"
    assert channels[0]["proof_lane_id"] == "web.auth"
