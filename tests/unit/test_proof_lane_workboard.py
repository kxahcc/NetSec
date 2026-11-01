from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_control_plane.proof_lane_workboard import (  # noqa: E402
    COMMAND_STAGE,
    L3_STAGE,
    POC_STAGE,
    build_lane_workboard,
)
from netsec_control_plane.app import _host_stage_channels_for_lane_stage  # noqa: E402


def _event(stage: str, objects: dict[str, list[dict]]) -> dict:
    return {
        "event_type": "agent_runtime.tool_loop_turn_recorded",
        "run_id": "run-1",
        "payload": {
            "metadata": {
                "host_stage_node": stage,
                "final_content_json": objects,
            }
        },
    }


def test_info_exposure_terminal_after_l3() -> None:
    board = build_lane_workboard(
        (
            {
                "channel_id": "obligation:info",
                "category": "info_disclosure",
            },
        ),
        (
            _event(
                L3_STAGE,
                {
                    "l3_candidates": [
                        {
                            "id": "candidate:info",
                            "work_order_ref": "obligation:info",
                            "proof_lane_id": "web.info_exposure",
                        }
                    ]
                },
            ),
        ),
        run_id="run-1",
    )

    item = board["items"][0]
    assert item["required_stages"] == [L3_STAGE]
    assert item["completed_stages"] == [L3_STAGE]
    assert item["current_stage"] == ""
    assert item["terminal"] is True


def test_declared_claim_objects_complete_their_lane_stage() -> None:
    board = build_lane_workboard(
        (
            {
                "channel_id": "obligation:sqli",
                "category": "sqli",
                "proof_lane_id": "web.sqli",
            },
        ),
        (
            {
                "event_type": "agent_runtime.tool_loop_turn_recorded",
                "run_id": "run-1",
                "payload": {
                    "metadata": {
                        "declared_claim_objects": [
                            {
                                "id": "candidate:sqli",
                                "work_order_ref": "obligation:sqli",
                                "class": "sqli",
                                "evidence_ref": "ev_sqli",
                            }
                        ]
                    }
                },
            },
        ),
        run_id="run-1",
    )

    item = board["items"][0]
    assert item["completed_stages"] == [L3_STAGE]
    assert item["current_stage"] == ""
    assert item["terminal"] is True


def test_command_lane_advances_to_command_stage_after_poc() -> None:
    board = build_lane_workboard(
        (
            {
                "channel_id": "obligation:cmdi",
                "category": "command_injection",
                "required_proof_depth": [
                    "poc_strategy",
                    "exploit_primitive",
                ],
            },
        ),
        (
            _event(
                L3_STAGE,
                {
                    "l3_candidates": [
                        {
                            "id": "candidate:cmdi-l3",
                            "work_order_ref": "obligation:cmdi",
                            "proof_lane_id": "web.command_injection",
                        }
                    ]
                },
            ),
            _event(
                POC_STAGE,
                {
                    "poc_strategies": [
                        {
                            "id": "poc_strategy:cmdi",
                            "channel_refs": ["obligation:cmdi"],
                            "proof_lane_id": "web.command_injection",
                        }
                    ]
                },
            ),
        ),
        run_id="run-1",
    )

    item = board["items"][0]
    assert item["completed_stages"] == [L3_STAGE, POC_STAGE]
    assert item["current_stage"] == COMMAND_STAGE
    assert board["counts_by_stage"] == {COMMAND_STAGE: 1}


def test_unattributed_stage_refs_are_reported() -> None:
    board = build_lane_workboard(
        (),
        (
            _event(
                L3_STAGE,
                {
                    "l3_candidates": [
                        {
                            "id": "candidate:orphan",
                            "work_order_ref": "obligation:orphan",
                        }
                    ]
                },
            ),
        ),
        run_id="run-1",
    )

    assert board["items"] == []
    assert board["unattributed_refs"][0]["ref"] == "candidate:orphan"


def test_lane_workboard_filters_node_inputs_by_current_stage() -> None:
    state = SimpleNamespace(
        attack_channels=(
            {"channel_id": "obligation:l3", "finding_id": "candidate:l3"},
            {"channel_id": "obligation:poc", "finding_id": "candidate:poc"},
        ),
        metadata={
            "proof_lane_workboard": {
                "schema_version": "netsec.proof_lane_workboard/1",
                "items": [
                    {
                        "channel_id": "obligation:l3",
                        "finding_id": "candidate:l3",
                        "current_stage": L3_STAGE,
                    },
                    {
                        "channel_id": "obligation:poc",
                        "finding_id": "candidate:poc",
                        "current_stage": POC_STAGE,
                    },
                ],
            }
        },
    )

    assert _host_stage_channels_for_lane_stage(state, L3_STAGE) == (
        {"channel_id": "obligation:l3", "finding_id": "candidate:l3"},
    )
    assert _host_stage_channels_for_lane_stage(state, POC_STAGE) == (
        {"channel_id": "obligation:poc", "finding_id": "candidate:poc"},
    )


def test_lane_workboard_filters_node_inputs_by_objective_categories() -> None:
    state = SimpleNamespace(
        attack_channels=(
            {
                "channel_id": "obligation:sqli",
                "finding_id": "candidate:sqli",
                "category": "sqli",
            },
            {
                "channel_id": "obligation:xss",
                "finding_id": "candidate:xss",
                "category": "xss",
            },
        ),
        metadata={
            "scope_objectives": "Only validate SQL injection. Do not test other classes.",
            "proof_lane_workboard": {
                "schema_version": "netsec.proof_lane_workboard/1",
                "items": [
                    {
                        "channel_id": "obligation:sqli",
                        "finding_id": "candidate:sqli",
                        "current_stage": L3_STAGE,
                    },
                    {
                        "channel_id": "obligation:xss",
                        "finding_id": "candidate:xss",
                        "current_stage": L3_STAGE,
                    },
                ],
            },
        },
    )

    assert _host_stage_channels_for_lane_stage(state, L3_STAGE) == (
        {
            "channel_id": "obligation:sqli",
            "finding_id": "candidate:sqli",
            "category": "sqli",
        },
    )
