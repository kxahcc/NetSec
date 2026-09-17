from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))

from netsec_control_plane.stage_gates import (  # noqa: E402
    StageGateEvaluateRequest,
    StageGateStore,
    evaluate_stage_gate,
)


def test_channel_review_reading_names_what_is_missing() -> None:
    result = evaluate_stage_gate(
        "channel_review",
        {
            "engagement_id": "eng-1",
            "active_channels": 3,
            "channels_with_work_orders": 2,
        },
    )
    assert result.passed is False
    assert "still missing" in result.blocker
    assert any(item["key"] == "channels_with_work_orders" and not item["met"] for item in result.requirements)
    # The reading is what an operator consumes: one gap entry per unmet item.
    assert [gap["key"] for gap in result.gaps] == ["channels_with_work_orders"]
    assert result.gaps[0]["missing"] == "channels_with_work_orders"


def test_a_met_reading_has_no_gaps() -> None:
    result = evaluate_stage_gate(
        "asset_discovery", {"engagement_id": "eng-1", "approved_assets": 1}
    )
    assert result.passed is True and result.gaps == () and result.blocker == ""


def test_channel_review_gate_passes_when_covered() -> None:
    result = evaluate_stage_gate(
        "channel_review",
        {
            "engagement_id": "eng-1",
            "active_channels": 3,
            "channels_with_work_orders": 3,
        },
    )
    assert result.passed is True
    assert result.blocker == ""


def test_web_surface_gate_uses_coverage_ratio() -> None:
    blocked = evaluate_stage_gate(
        "web_surface",
        {"approved_assets": 10, "assessed_assets": 7},
    )
    assert blocked.passed is False
    passed = evaluate_stage_gate(
        "web_surface",
        {"approved_assets": 10, "assessed_assets": 8},
    )
    assert passed.passed is True


def test_report_gate_requires_evidence_and_ready_flag() -> None:
    blocked = evaluate_stage_gate(
        "report",
        {"evidence_judgements_accepted": 1, "report_ready": False},
    )
    assert blocked.passed is False
    passed = evaluate_stage_gate(
        "report",
        {"evidence_judgements_accepted": 2, "report_ready": True},
    )
    assert passed.passed is True


def test_stage_gate_store_roundtrip_and_latest(tmp_path: Path) -> None:
    store = StageGateStore(tmp_path / "stage-gates.json")
    result = evaluate_stage_gate(
        "asset_discovery",
        {"engagement_id": "eng-1", "approved_assets": 1},
    )
    store.record("eng-1", StageGateEvaluateRequest(stage="asset_discovery"), result)
    later = evaluate_stage_gate(
        "asset_discovery",
        {"engagement_id": "eng-1", "approved_assets": 0},
    )
    store.record("eng-1", StageGateEvaluateRequest(stage="asset_discovery"), later)
    latest = store.latest_for_stage("eng-1", "asset_discovery")
    assert latest is not None and latest.passed is False
    assert len(store.list("eng-1")) == 2
