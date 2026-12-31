from __future__ import annotations

import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "cli"))

from netsec_runtime_v3_cli.scheduling_research import (  # noqa: E402
    FixedBudgetPolicy,
    SchedulingSlice,
    VerifiedProgressPolicy,
    calibration_metrics,
    compare_policies,
    read_slices_jsonl,
    replay_policy,
    write_slices_jsonl,
)


def _slices() -> list[SchedulingSlice]:
    return [
        SchedulingSlice(
            entry_id="task-a",
            slice_index=0,
            cost_usd=1.0,
            verified_gain=0.0,
            official_solved=None,
            predicted_success=0.8,
            label_source="missing",
        ),
        SchedulingSlice(
            entry_id="task-a",
            slice_index=1,
            cost_usd=1.0,
            verified_gain=1.0,
            official_progress=1.0,
            official_solved=True,
            official_score_delta=10.0,
            predicted_success=0.8,
            label_source="official_catalog",
        ),
        SchedulingSlice(
            entry_id="task-b",
            slice_index=0,
            cost_usd=1.0,
            verified_gain=5.0,
            official_progress=0.5,
            predicted_success=0.2,
            label_source="missing",
        ),
        SchedulingSlice(
            entry_id="task-b",
            slice_index=1,
            cost_usd=1.0,
            verified_gain=0.0,
            official_progress=1.0,
            official_solved=False,
            official_score_delta=0.0,
            predicted_success=0.2,
            label_source="official_catalog",
        ),
    ]


def test_research_slices_round_trip_jsonl(tmp_path: Path) -> None:
    path = write_slices_jsonl(tmp_path / "slices.jsonl", _slices())
    loaded = read_slices_jsonl(path)
    assert len(loaded) == 4
    assert loaded[0].entry_id == "task-a"
    assert loaded[-1].official_solved is False


def test_replay_policy_respects_budget_and_reports_starvation() -> None:
    slices = _slices()
    fair = replay_policy(
        slices,
        VerifiedProgressPolicy(),
        total_budget_usd=3.0,
    )
    assert fair["policy_id"] == "verified_progress"
    assert fair["cost_usd"] == 3.0
    assert fair["budget_starvation_count"] == 1

    fixed = replay_policy(
        slices,
        FixedBudgetPolicy(),
        total_budget_usd=2.0,
    )
    assert fixed["policy_id"] == "fixed_budget"
    assert fixed["official_label_coverage"] == 0.5
    assert fixed["official_solved_count"] == 1


def test_calibration_metrics_use_only_official_labels() -> None:
    metrics = calibration_metrics(_slices())
    assert metrics["sample_count"] == 2
    assert metrics["label_coverage"] == 1.0
    assert metrics["brier_score"] == 0.04
    assert metrics["ece"] == 0.2

    missing = calibration_metrics(
        [
            SchedulingSlice(
                entry_id="unlabelled",
                predicted_success=0.9,
                label_source="missing",
            )
        ]
    )
    assert missing["sample_count"] == 0
    assert missing["brier_score"] is None
    assert missing["ece"] is None


def test_compare_policies_is_deterministic_and_reports_regret() -> None:
    first = compare_policies(
        _slices(),
        total_budget_usd=4.0,
        seed=7,
    )
    second = compare_policies(
        _slices(),
        total_budget_usd=4.0,
        seed=7,
    )
    assert first == second
    assert first["schema_version"] == (
        "netsec.runtime_v3_scheduling_policy_comparison/1"
    )
    ids = [item["policy_id"] for item in first["policies"]]
    assert ids == [
        "fixed_budget",
        "fair_round_robin",
        "verified_progress",
        "ucb",
        "thompson",
        "successive_halving",
    ]
    assert all("regret_vs_baseline" in item for item in first["policies"])
    assert first["calibration"]["sample_count"] == 2
