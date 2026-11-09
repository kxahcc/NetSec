"""Channels in the handoff reach validation, not the judge."""
from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "services" / "agent-framework"))
sys.path.insert(0, str(REPO_ROOT / "services" / "api"))

from netsec_agent_framework.legacy_host_stage_graph import (  # noqa: E402
    _route_after_web_channel_review,
)
from netsec_control_plane.app_helpers import _host_stage_attack_channels  # noqa: E402


def test_channels_without_work_order_refs_still_go_to_validation() -> None:
    """Measured on eng_phase1e_final_20261025: the model reviewed 8 channels,
    said "start_validation_nodes" as its next action, but the structured output
    did not spell the ``work_order_refs`` field. The router sent the run to
    the evidence judge, which had nothing to judge — zero vulnerability tests."""

    state = {
        "status": "completed",
        "attack_channels": [{"channel_id": "ch1", "category": "login-interface"}],
        "work_order_refs": [],  # the field the model didn't spell
    }
    assert _route_after_web_channel_review(state) == "work_orders_ready"


def test_no_channels_and_no_work_orders_go_to_judge() -> None:
    state = {"status": "completed", "attack_channels": [], "work_order_refs": []}
    assert _route_after_web_channel_review(state) == "no_work_orders"


def test_waiting_state_still_waits() -> None:
    state = {"status": "waiting_worker", "attack_channels": [{"channel_id": "ch1"}]}
    assert _route_after_web_channel_review(state) == "waiting_for_host_state"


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
