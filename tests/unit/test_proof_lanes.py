from __future__ import annotations

import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_control_plane.proof_lanes import (  # noqa: E402
    proof_lane_for_class,
    proof_lane_plan,
)


def test_aliases_resolve_to_one_stable_lane() -> None:
    assert proof_lane_for_class("sql_injection").lane_id == "web.sqli"
    assert proof_lane_for_class("sqli").lane_id == "web.sqli"
    assert proof_lane_for_class("file_inclusion").lane_id == "web.path_traversal"
    assert proof_lane_for_class("rce").lane_id == "web.command_injection"


def test_unknown_class_gets_generic_contract() -> None:
    lane = proof_lane_for_class("custom_protocol_abuse")
    assert lane.lane_id == "generic.validation"
    assert lane.evidence_shapes
    assert lane.proof_steps


def test_plan_groups_channels_and_keeps_channel_identity() -> None:
    plan = proof_lane_plan(
        (
            {
                "channel_id": "obligation:sqli-1",
                "category": "sql_injection",
            },
            {
                "channel_id": "obligation:sqli-2",
                "category": "sqli",
            },
            {
                "channel_id": "obligation:xss-1",
                "category": "xss",
            },
        )
    )

    by_lane = {row["lane_id"]: row for row in plan}
    assert set(by_lane) == {"web.sqli", "web.xss"}
    assert by_lane["web.sqli"]["channel_ids"] == [
        "obligation:sqli-1",
        "obligation:sqli-2",
    ]
    assert by_lane["web.sqli"]["classes"] == ["sql_injection", "sqli"]
    assert "differential" in by_lane["web.sqli"]["evidence_shapes"]


def test_lane_contracts_are_target_independent() -> None:
    source = (
        ROOT / "services" / "api" / "netsec_control_plane" / "proof_lanes.py"
    ).read_text(encoding="utf-8")
    assert "DVWA" not in source
    assert "127.0.0.1" not in source
