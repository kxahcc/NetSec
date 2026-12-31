from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "cli"))

from agent.runtime import RuntimeV3SQLiteStore  # noqa: E402
from netsec_runtime_v3_contracts import RunEventType, TaskSpec  # noqa: E402
from netsec_runtime_v3_cli.competition_budget import (  # noqa: E402
    CampaignBudgetPool,
    CompetitionBudgetPolicy,
)
from netsec_runtime_v3_cli.competition_progress import (  # noqa: E402
    CampaignProgressStateStore,
    PersistedProgressEntry,
    VERIFIED_PROGRESS_SIGNAL_VERSION,
    continuation_priority,
    estimate_verified_progress,
    normalized_progress_cost,
)


def _store_with_run(tmp_path: Path, run_id: str = "run-progress") -> Path:
    path = tmp_path / "state" / "runtime-v3.sqlite3"
    store = RuntimeV3SQLiteStore(path)
    try:
        store.create_run(
            run_id,
            TaskSpec(
                task_id="task-progress",
                objective="Measure durable progress.",
            ),
        )
    finally:
        store.close()
    return path


def _append(store_path: Path, run_id: str = "run-progress") -> RuntimeV3SQLiteStore:
    return RuntimeV3SQLiteStore(store_path)


def test_verified_progress_uses_durable_events_and_deduplicates_results(
    tmp_path: Path,
) -> None:
    store_path = _store_with_run(tmp_path)
    store = _append(store_path)
    try:
        for index in range(20):
            store.append_event(
                "run-progress",
                RunEventType.EVIDENCE_BOUND,
                {"evidence_id": f"evidence-{index}"},
                idempotency_key=f"evidence-{index}",
                evidence_id=f"evidence-{index}",
            )
        for index in range(20):
            store.append_event(
                "run-progress",
                RunEventType.ARTIFACT_CREATED,
                {"artifact": {"artifact_id": f"artifact-{index}"}},
                idempotency_key=f"artifact-{index}",
            )
        for index in range(10):
            store.append_event(
                "run-progress",
                RunEventType.CLAIM_SUBMITTED,
                {"claim": {"claim_id": f"claim-{index}"}},
                idempotency_key=f"claim-{index}",
            )
    finally:
        store.close()

    noise = estimate_verified_progress(store_path, "run-progress")
    assert noise.available is True
    assert noise.verified_gain == 0.0
    assert noise.evidence_bound == 20
    assert noise.novel_evidence == 1

    store = _append(store_path)
    try:
        store.append_event(
            "run-progress",
            RunEventType.OFFICIAL_RESULT_RECORDED,
            {
                "finding": {
                    "finding_id": "official-finding-1",
                    "verified_result": "flag{official}",
                }
            },
            idempotency_key="official-1",
        )
    finally:
        store.close()
    official = estimate_verified_progress(
        store_path,
        "run-progress",
        after_sequence=noise.last_sequence,
    )
    assert official.available is True
    assert official.official_results == 1
    assert official.verified_gain == 6.0
    assert official.verified_gain > noise.verified_gain

    store = _append(store_path)
    try:
        store.append_event(
            "run-progress",
            RunEventType.OFFICIAL_RESULT_RECORDED,
            {
                "finding": {
                    "finding_id": "official-finding-1",
                    "verified_result": "flag{official}",
                }
            },
            idempotency_key="official-duplicate",
        )
        store.append_event(
            "run-progress",
            RunEventType.EVALUATOR_FEEDBACK,
            {
                "feedback": {
                    "status": "accepted",
                    "receipt": {"disposition": "duplicate"},
                }
            },
            idempotency_key="duplicate-feedback",
        )
        for index in range(8):
            store.append_event(
                "run-progress",
                RunEventType.TOOL_FAILED,
                {"summary": "managed tool failure"},
                idempotency_key=f"failed-tool-{index}",
            )
    finally:
        store.close()
    duplicate = estimate_verified_progress(
        store_path,
        "run-progress",
        after_sequence=official.last_sequence,
    )
    assert duplicate.official_results == 0
    assert duplicate.evaluator_duplicates == 1
    assert duplicate.failed_tools == 8
    assert duplicate.verified_gain == 0.0


def test_repeated_identical_evidence_never_becomes_spendable_progress(
    tmp_path: Path,
) -> None:
    store_path = _store_with_run(tmp_path)
    store = _append(store_path)
    try:
        for index in range(30):
            store.append_event(
                "run-progress",
                RunEventType.EVIDENCE_BOUND,
                {
                    "evidence_id": f"repeated-{index}",
                    "evidence": {
                        "evidence_id": f"repeated-{index}",
                        "target": "http://target.example:8080",
                        "kind": "http",
                        "summary": "same response",
                        "artifact": {
                            "artifact_id": f"artifact-{index}",
                            "sha256": "a" * 64,
                        },
                    },
                },
                idempotency_key=f"repeated-{index}",
                evidence_id=f"repeated-{index}",
            )
    finally:
        store.close()

    first = estimate_verified_progress(store_path, "run-progress")
    assert first.evidence_bound == 30
    assert first.novel_evidence == 1
    assert first.verified_gain == 0.0

    store = _append(store_path)
    try:
        for index in range(30, 50):
            store.append_event(
                "run-progress",
                RunEventType.EVIDENCE_BOUND,
                {
                    "evidence_id": f"repeated-{index}",
                    "evidence": {
                        "evidence_id": f"repeated-{index}",
                        "target": "HTTP://TARGET.EXAMPLE:8080",
                        "kind": "HTTP",
                        "summary": "same response   ",
                        "artifact": {
                            "artifact_id": f"artifact-{index}",
                            "sha256": "A" * 64,
                        },
                    },
                },
                idempotency_key=f"repeated-{index}",
                evidence_id=f"repeated-{index}",
            )
    finally:
        store.close()

    later = estimate_verified_progress(
        store_path,
        "run-progress",
        after_sequence=first.last_sequence,
    )
    assert later.evidence_bound == 20
    assert later.novel_evidence == 0
    assert later.verified_gain == 0.0


def test_duplicate_official_results_and_evaluator_feedback_do_not_rescore(
    tmp_path: Path,
) -> None:
    store_path = _store_with_run(tmp_path)
    store = _append(store_path)
    try:
        for index in range(2):
            store.append_event(
                "run-progress",
                RunEventType.OFFICIAL_RESULT_RECORDED,
                {
                    "finding": {
                        "finding_id": f"finding-{index}",
                        "verified_result": "flag{one-and-only}",
                    }
                },
                idempotency_key=f"official-{index}",
            )
            store.append_event(
                "run-progress",
                RunEventType.EVALUATOR_FEEDBACK,
                {
                    "feedback": {
                        "status": "accepted",
                        "receipt": {
                            "disposition": "accepted",
                            "accepted_answer": "flag{one-and-only}",
                        },
                    }
                },
                idempotency_key=f"feedback-{index}",
            )
    finally:
        store.close()

    snapshot = estimate_verified_progress(store_path, "run-progress")
    assert snapshot.official_results == 1
    assert snapshot.evaluator_accepted == 1
    assert snapshot.evaluator_duplicates == 1
    assert snapshot.verified_gain == 6.5


def test_progress_cost_and_priority_are_bounded_and_explainable() -> None:
    cost = normalized_progress_cost(
        {"max_cost_usd": 0.2, "max_uncached_tokens": 500},
        {"max_cost_usd": 1.0, "max_uncached_tokens": 1000},
    )
    assert cost == 0.5

    priority = continuation_priority(
        verified_gain=6.0,
        min_verified_gain=1.0,
        productive_posterior=0.8,
        normalized_cost=cost,
    )
    assert priority == pytest.approx(9.6)
    assert continuation_priority(
        verified_gain=0.0,
        min_verified_gain=1.0,
        productive_posterior=0.8,
        normalized_cost=0.1,
    ) == 0.0
    boosted = continuation_priority(
        verified_gain=6.0,
        min_verified_gain=1.0,
        productive_posterior=0.8,
        normalized_cost=cost,
        official_progress=0.5,
    )
    assert boosted == pytest.approx(12.0)


def test_official_progress_ratio_comes_only_from_structured_receipt_counts(
    tmp_path: Path,
) -> None:
    store_path = _store_with_run(tmp_path)
    store = _append(store_path)
    try:
        store.append_event(
            "run-progress",
            RunEventType.EVALUATOR_FEEDBACK,
            {
                "feedback": {
                    "status": "accepted",
                    "receipt": {
                        "disposition": "accepted",
                        "completion": "partial",
                        "completed_count": 2,
                        "total_count": 4,
                    },
                }
            },
            idempotency_key="official-progress",
        )
    finally:
        store.close()

    snapshot = estimate_verified_progress(store_path, "run-progress")
    assert snapshot.official_progress == 0.5
    assert snapshot.as_metrics()["official_progress"] == 0.5


def test_missing_event_store_fails_closed_for_automatic_continuation(
    tmp_path: Path,
) -> None:
    snapshot = estimate_verified_progress(
        tmp_path / "missing.sqlite3",
        "run-missing",
        after_sequence=4,
    )
    assert snapshot.available is False
    assert snapshot.verified_gain == 0.0
    assert snapshot.last_sequence == 4
    assert snapshot.reason == "event_store_missing"


def test_verified_budget_pool_tracks_posterior_and_resets_cost_baseline() -> None:
    policy = CompetitionBudgetPolicy(
        mode="verified_progress",
        max_continuations_per_task=2,
        continuation_fraction=0.5,
        max_task_multiplier=2.0,
        min_progress_gain=1.0,
    )
    pool = CampaignBudgetPool(
        policy=policy,
        campaign_limits={
            "max_cost_usd": 0.20,
            "max_total_tokens": 300_000,
            "max_uncached_tokens": 150_000,
            "max_tool_calls": 80,
        },
        task_caps={
            "first": {
                "max_cost_usd": 0.12,
                "max_total_tokens": 200_000,
                "max_uncached_tokens": 100_000,
                "max_tool_calls": 40,
            },
            "second": {
                "max_cost_usd": 0.12,
                "max_total_tokens": 200_000,
                "max_uncached_tokens": 100_000,
                "max_tool_calls": 40,
            },
        },
    )
    pool.record_usage(
        "first",
        {
            "run": {
                "usage": {
                    "estimated_cost_usd": 0.05,
                    "total_tokens": 50_000,
                    "uncached_tokens": 25_000,
                    "tool_calls": 10,
                }
            }
        },
    )
    pool.record_usage(
        "second",
        {
            "run": {
                "usage": {
                    "estimated_cost_usd": 0.10,
                    "total_tokens": 100_000,
                    "uncached_tokens": 50_000,
                    "tool_calls": 20,
                }
            }
        },
    )
    assert pool.posterior_productive("second") == 0.5
    pool.record_slice_outcome("second", productive=True)
    assert pool.posterior_productive("second") == pytest.approx(2.0 / 3.0)

    extension = pool.extension_for(
        "second",
        active_entry_ids={"second"},
        progress_gain=6.0,
        exhausted_fields=("max_cost_usd",),
        priority_index=8.0,
    )
    assert extension is not None
    assert extension["productive_posterior"] == pytest.approx(0.666667)
    assert extension["normalized_cost"] == pytest.approx(0.5)
    assert extension["priority_index"] == 8.0
    pool.apply_extension(extension, active_entry_ids={"second"})
    assert pool.usage_baselines["second"]["max_cost_usd"] == 0.10
    assert pool.normalized_usage_cost("second") == 0.0
    assert pool.snapshot({"second"})["productive_posteriors"]["second"] == pytest.approx(
        0.666667
    )


def test_progress_state_round_trips_and_rejects_other_campaign(tmp_path: Path) -> None:
    path = tmp_path / "campaign.progress-state.json"
    store = CampaignProgressStateStore(path, campaign_id="campaign-a")
    entry = PersistedProgressEntry(
        last_event_sequence=12,
        cumulative_verified_gain=6.0,
        continuation_baseline=2.0,
        observed_slices=2,
        productive_slices=1,
        usage_baseline={"max_cost_usd": 0.1},
        snapshot={
            "available": True,
            "verified_gain": 4.0,
            "signal_version": VERIFIED_PROGRESS_SIGNAL_VERSION,
        },
    )
    store.save({"task-a": entry})
    assert store.load() == {"task-a": entry}
    assert CampaignProgressStateStore(path, campaign_id="campaign-b").load() is None

    payload = json.loads(path.read_text(encoding="utf-8"))
    payload["entries"]["task-a"]["observed_slices"] = "bad"
    path.write_text(json.dumps(payload), encoding="utf-8")
    assert store.load() is None


def test_previous_progress_signal_version_recalculates_without_failing_closed(
    tmp_path: Path,
) -> None:
    path = tmp_path / "campaign.progress-state.json"
    store = CampaignProgressStateStore(path, campaign_id="campaign-a")
    entry = PersistedProgressEntry(
        last_event_sequence=12,
        cumulative_verified_gain=3.0,
        continuation_baseline=0.0,
        observed_slices=1,
        productive_slices=1,
        usage_baseline={},
        snapshot={
            "available": True,
            "verified_gain": 3.0,
            "signal_version": "netsec.runtime_v3_verified_progress/1",
        },
    )
    store.save({"task-a": entry})
    assert store.load() == {}


def test_verified_progress_policy_requires_positive_threshold() -> None:
    with pytest.raises(ValueError, match="positive min_progress_gain"):
        CompetitionBudgetPolicy(
            mode="verified_progress",
            min_progress_gain=0.0,
        )
