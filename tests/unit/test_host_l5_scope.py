from __future__ import annotations

import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane.proof_lanes import proof_contract_for_channel  # noqa: E402


def test_l5_requirement_uses_structural_lane_flags_not_labels() -> None:
    channels = (
        {
            "channel_id": "finding:login-interface-xss-looking-name",
            "category": "auth",
            "requires_l5": False,
        },
        {
            "channel_id": "candidate:config-command-looking-name",
            "category": "info_disclosure",
            "requires_l5": False,
        },
        {
            "channel_id": "candidate:command",
            "category": "command_injection",
            "requires_l5": True,
        },
        {
            "channel_id": "candidate:novel",
            "category": "prototype_pollution",
            "requires_l5": True,
        },
    )

    assert [
        channel["channel_id"]
        for channel in channels
        if proof_contract_for_channel(channel).requires_l5
    ] == ["candidate:command", "candidate:novel"]


def test_l5_does_not_infer_depth_from_a_class_label_when_the_flag_is_absent() -> None:
    channels = (
        {"channel_id": "candidate:sqli", "category": "sqli"},
        {"channel_id": "candidate:cmdi", "category": "command_injection"},
        {"channel_id": "candidate:auth", "category": "auth"},
    )

    assert all(
        not proof_contract_for_channel(channel).requires_l5
        for channel in channels
    )


def test_l4_requirement_is_separate_from_l5_requirement() -> None:
    channels = (
        {
            "channel_id": "candidate:sqli",
            "category": "sqli",
            "requires_l4": False,
            "requires_l5": False,
        },
        {
            "channel_id": "candidate:cmdi",
            "category": "command_injection",
            "requires_l4": True,
            "requires_l5": True,
        },
    )

    contracts = [proof_contract_for_channel(channel) for channel in channels]
    assert [lane.lane_id for lane in contracts if lane.requires_l4]
    assert [lane.lane_id for lane in contracts if lane.requires_l5]
