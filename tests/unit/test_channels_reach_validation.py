"""Channels in the handoff reach validation, not the judge."""
from __future__ import annotations

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "services" / "agent-framework"))

from netsec_agent_framework.host_stage_graph import (  # noqa: E402
    _route_after_web_channel_review,
)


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
