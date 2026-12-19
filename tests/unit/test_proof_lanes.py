from __future__ import annotations

import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane.proof_lanes import (  # noqa: E402
    proof_lane_for_class,
    proof_lane_plan,
    proof_lane_stage_plan,
    proof_lane_requirements,
)


def test_aliases_resolve_to_one_stable_lane() -> None:
    assert proof_lane_for_class("sql_injection").lane_id == "web.sqli"
    assert proof_lane_for_class("sqli").lane_id == "web.sqli"
    assert proof_lane_for_class("file_inclusion").lane_id == "web.path_traversal"
    assert proof_lane_for_class("rce").lane_id == "web.command_injection"
    assert proof_lane_for_class("exposed-config").lane_id == "web.info_exposure"
    assert proof_lane_for_class("autoindex").lane_id == "web.info_exposure"


def test_unknown_class_gets_generic_contract() -> None:
    lane = proof_lane_for_class("custom_protocol_abuse")
    assert lane.lane_id == "declared.custom_protocol_abuse"
    assert lane.evidence_shapes
    assert lane.proof_steps
    assert lane.candidate_tools == ()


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
    assert by_lane["web.sqli"]["classes"] == ["sqli"]
    assert by_lane["web.sqli"]["evidence_shapes"] == [
        "other:target-specific-effect"
    ]


def test_lane_contracts_are_target_independent() -> None:
    source = (
        ROOT / "services" / "control_plane" / "netsec_control_plane" / "proof_lanes.py"
    ).read_text(encoding="utf-8")
    assert "DVWA" not in source
    assert "127.0.0.1" not in source
    for tool_id in (
        "sqlmap_safe_probe",
        "dalfox_xss_scan",
        "ffuf_content_discovery",
        "browser_verify",
        "hydra_wordlist_brute",
        "nuclei_safe_templates",
    ):
        assert tool_id not in source


def test_info_exposure_does_not_force_deeper_proof_stages() -> None:
    requirements = proof_lane_requirements(
        ({"category": "security_misconfiguration"}, {"category": "auth"})
    )

    assert requirements["active_proof_lane_ids"] == [
        "web.auth",
        "web.info_exposure",
    ]
    assert requirements["requires_poc_strategy"] is False
    assert requirements["requires_command_primitive"] is False
    assert requirements["requires_l4"] is False
    assert requirements["requires_l5"] is False


def test_proof_depth_is_declared_not_inferred_from_the_class() -> None:
    class_only = proof_lane_requirements(({"category": "command_injection"},))
    declared = proof_lane_requirements(
        (
            {
                "category": "command_injection",
                "required_proof_depth": [
                    "poc_strategy",
                    "exploit_primitive",
                    "control",
                    "impact",
                ],
            },
        )
    )

    assert class_only["requires_poc_strategy"] is False
    assert class_only["requires_command_primitive"] is False
    assert class_only["requires_l4"] is False
    assert class_only["requires_l5"] is False
    assert declared["requires_poc_strategy"] is True
    assert declared["requires_command_primitive"] is True
    assert declared["requires_l4"] is True
    assert declared["requires_l5"] is True


def test_stage_plan_excludes_lanes_that_stop_at_evidence() -> None:
    channels = (
        {"channel_id": "auth-1", "category": "auth"},
        {
            "channel_id": "cmdi-1",
            "category": "command_injection",
            "required_proof_depth": ["poc_strategy", "exploit_primitive", "control", "impact"],
        },
        {
            "channel_id": "sqli-1",
            "category": "sqli",
            "required_proof_depth": ["poc_strategy"],
        },
    )

    command_plan = proof_lane_stage_plan(channels, stage="command_primitive")
    l5_plan = proof_lane_stage_plan(channels, stage="l5_impact")

    assert [row["lane_id"] for row in command_plan] == [
        "web.command_injection"
    ]
    assert [row["lane_id"] for row in l5_plan] == ["web.command_injection"]
    assert command_plan[0]["channel_ids"] == ["cmdi-1"]
    assert command_plan[0]["candidate_tools"] == []
