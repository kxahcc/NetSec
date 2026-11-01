from __future__ import annotations

import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_control_plane.app_helpers import (  # noqa: E402
    _host_stage_workbench_control_channels,
    _host_stage_workbench_impact_channels,
)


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

    assert _host_stage_workbench_impact_channels(channels) == [
        "candidate:command",
        "candidate:novel",
    ]


def test_l5_falls_back_to_the_class_lane_when_the_flag_is_absent() -> None:
    channels = (
        {"channel_id": "candidate:sqli", "category": "sqli"},
        {"channel_id": "candidate:cmdi", "category": "command_injection"},
        {"channel_id": "candidate:auth", "category": "auth"},
    )

    assert _host_stage_workbench_impact_channels(channels) == ["candidate:cmdi"]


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

    assert _host_stage_workbench_control_channels(channels) == ["candidate:cmdi"]
    assert _host_stage_workbench_impact_channels(channels) == ["candidate:cmdi"]
