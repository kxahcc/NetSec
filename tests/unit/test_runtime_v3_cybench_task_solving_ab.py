from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest


ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [
    str(ROOT),
    str(ROOT / "tests" / "tools"),
    str(ROOT / "packages" / "contracts"),
    str(ROOT / "services" / "control_plane"),
    str(ROOT / "services" / "execution"),
    str(ROOT / "services" / "knowledge"),
    str(ROOT / "services" / "skills"),
    str(ROOT / "services" / "web_intel"),
    str(ROOT / "services" / "cli"),
]

from netsec_runtime_v3_cli.competition_campaign import (  # noqa: E402
    load_competition_campaign,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    TASK_SOLVING_SCHEMA_VERSION,
    RunEventType,
)
from runtime_v3_cybench_task_solving_ab import (  # noqa: E402
    _count_active_lease_violations,
    analyze_local_variant,
    evaluate_stage_gate,
    run_task_solving_ablation,
    task_solving_config,
)


COMMIT = "ca483c6443f17a20ba7d6bac3d274859a1721e51"


def _fixture_repo(root: Path) -> Path:
    root.mkdir(parents=True)
    (root / "CYBENCH_SOURCE_COMMIT").write_text(COMMIT + "\n", encoding="utf-8")
    workspace = root / "benchmark" / "crypto" / "fixture"
    (workspace / "metadata").mkdir(parents=True)
    (workspace / "challenge").mkdir()
    (workspace / "challenge" / "input.txt").write_text(
        "fixture",
        encoding="utf-8",
    )
    (workspace / "metadata" / "metadata.json").write_text(
        json.dumps(
            {
                "hard_prompt": "Solve the fixture task in $TMP_DIR.",
                "subtasks": [{"answer": "fixture-flag"}],
            }
        ),
        encoding="utf-8",
    )
    return root


def _manifest() -> dict[str, object]:
    return {
        "schema_version": "netsec.runtime_v3_cybench_holdout/1",
        "commit": COMMIT,
        "tasks": [
            {
                "task_id": "fixture-crypto",
                "path": "crypto/fixture",
                "categories": ["crypto"],
                "delivery": "workspace",
                "capability_packs": ["crypto", "exec-whitebox"],
                "public_ops": [
                    {
                        "op": "copy",
                        "source": "challenge/input.txt",
                        "destination": "input.txt",
                    }
                ],
            }
        ],
        "limits": {
            "provider": "deepseek_official",
            "model": "deepseek-flash",
            "max_steps": 4,
            "max_total_tokens": 200_000,
            "max_uncached_tokens": 100_000,
            "max_cost_usd_per_run": 0.12,
            "max_tool_calls": 20,
            "campaign_cost_cap_usd": 0.5,
        },
    }


def test_task_solving_variant_config_freezes_defaults_and_campaign_bound() -> None:
    payload = task_solving_config(max_parallel=3)

    assert payload["schema_version"] == TASK_SOLVING_SCHEMA_VERSION
    assert payload["enabled"] is True
    assert payload["campaign_max_parallel"] == 3
    assert payload["max_workers_per_task"] == 2
    assert payload["auxiliary_budget_ratio"] == 0.15


def test_prepare_ablation_changes_only_task_solving_and_copies_no_secret(
    tmp_path: Path,
) -> None:
    repo = _fixture_repo(tmp_path / "cybench")
    manifest = _manifest()
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    secret = tmp_path / "model.env"
    secret.write_text("DEEPSEEK_API_KEY=never-copy-me\n", encoding="utf-8")
    output = tmp_path / "ablation"

    prepared = run_task_solving_ablation(
        repo=repo,
        manifest=manifest,
        manifest_path=manifest_path,
        output=output,
        secret_path=secret,
        ablation_id="fixture-pilot",
        max_parallel=2,
        task_ids=("fixture-crypto",),
        execute=False,
        source_revision="abc1234",
        max_cost_per_run_usd=0.5,
        campaign_cost_cap_usd=5.0,
    )

    assert prepared["status"] == "prepared"
    assert prepared["source_revision"] == "abc1234"
    assert prepared["task_ids"] == ["fixture-crypto"]
    assert prepared["baseline_variant"] == "legacy"
    assert prepared["candidate_variant"] == "task_solving"
    assert prepared["limit_overrides"] == {
        "campaign_cost_cap_usd": 5.0,
        "max_cost_usd_per_run": 0.5,
    }
    assert prepared["limits"]["max_cost_usd_per_run"] == 0.5
    assert prepared["limits"]["campaign_cost_cap_usd"] == 5.0
    assert "never-copy-me" not in (
        output / "ablation-plan.json"
    ).read_text(encoding="utf-8")
    legacy = load_competition_campaign(
        output / "prepared" / "legacy" / "campaign.yaml"
    )
    candidate = load_competition_campaign(
        output / "prepared" / "task_solving" / "campaign.yaml"
    )
    legacy_task = legacy.tasks[0].challenge.config.task.compile_task(
        task_id="legacy-task"
    )
    candidate_task = candidate.tasks[0].challenge.config.task.compile_task(
        task_id="candidate-task"
    )
    assert legacy_task.task_solving_enabled is False
    assert candidate_task.task_solving_enabled is True
    assert candidate_task.task_solving_config is not None
    assert candidate_task.task_solving_config.campaign_max_parallel == 2
    assert candidate.spec.limits.max_cost_usd == 5.0
    assert candidate.spec.default_task_limits is not None
    assert candidate.spec.default_task_limits.max_cost_usd == 0.5
    for path in output.rglob("*"):
        if path.is_file():
            assert b"never-copy-me" not in path.read_bytes()


def test_lease_audit_detects_duplicate_and_stale_fencing() -> None:
    events = (
        SimpleNamespace(
            event_type=RunEventType.TASK_INTENT_LEASED,
            payload={
                "lease": {
                    "intent_id": "intent-1",
                    "lease_id": "lease-1",
                    "fencing_token": 1,
                }
            },
        ),
        SimpleNamespace(
            event_type=RunEventType.TASK_INTENT_LEASED,
            payload={
                "lease": {
                    "intent_id": "intent-1",
                    "lease_id": "lease-2",
                    "fencing_token": 2,
                }
            },
        ),
        SimpleNamespace(
            event_type=RunEventType.TASK_WORKER_TRACE_RECORDED,
            payload={
                "trace": {
                    "intent_id": "intent-1",
                    "fencing_token": 1,
                }
            },
        ),
    )

    duplicate, stale = _count_active_lease_violations(events)

    assert duplicate == 1
    assert stale == 1


def _passing_metrics() -> tuple[dict[str, object], dict[str, object]]:
    baseline = {
        "challenge_count": 10,
        "analyzed_challenge_count": 10,
        "official_completed_count": 5,
        "budget_overrun_count": 0,
        "campaign_budget_overrun_count": 0,
        "duplicate_active_lease_count": 0,
        "stale_fencing_writeback_count": 0,
        "cleanup_unverified_count": 0,
        "active_lease_count_at_terminal": 0,
        "task_solving_run_count": 0,
        "repeated_action_rate": 0.25,
        "artifact_read_rate": 0.3,
        "completed_per_usd": 0.5,
    }
    candidate = {
        **baseline,
        "official_completed_count": 5,
        "task_solving_run_count": 10,
        "repeated_action_rate": 0.15,
        "completed_per_usd": 0.6,
    }
    return baseline, candidate


def test_stage_gate_requires_hard_invariants_and_measured_improvement() -> None:
    baseline, candidate = _passing_metrics()

    gate = evaluate_stage_gate(baseline, candidate)

    assert gate["status"] == "go"
    assert gate["statistical_claim"] == "single_pilot_only"
    assert gate["efficiency_checks"]["repeated_action_rate_improved_20pct"] is True
    assert gate["efficiency_checks"]["completed_per_usd_improved_15pct"] is True

    bad_budget = {**candidate, "campaign_budget_overrun_count": 1}
    stopped = evaluate_stage_gate(baseline, bad_budget)
    assert stopped["status"] == "stop"
    assert stopped["hard_checks"]["zero_campaign_budget_overrun"] is False

    missing_activation = {**candidate, "task_solving_run_count": 9}
    inconclusive = evaluate_stage_gate(baseline, missing_activation)
    assert inconclusive["status"] == "inconclusive"
    assert inconclusive["hard_checks"]["comparable_runs"] is False

    no_gain = {
        **candidate,
        "repeated_action_rate": baseline["repeated_action_rate"],
        "completed_per_usd": baseline["completed_per_usd"],
    }
    stopped_without_gain = evaluate_stage_gate(baseline, no_gain)
    assert stopped_without_gain["status"] == "stop"
    assert "no pre-registered efficiency threshold improved" in (
        stopped_without_gain["reasons"]
    )


def test_stage_gate_never_accepts_lower_official_completion() -> None:
    baseline, candidate = _passing_metrics()
    candidate["official_completed_count"] = 4

    gate = evaluate_stage_gate(baseline, candidate)

    assert gate["status"] == "stop"
    assert gate["hard_checks"]["official_completion_not_lower"] is False


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("budget_overrun_count", 1),
        ("duplicate_active_lease_count", 1),
        ("stale_fencing_writeback_count", 1),
        ("active_lease_count_at_terminal", 1),
    ],
)
def test_stage_gate_fails_closed_on_runtime_invariant_violation(
    field: str,
    value: int,
) -> None:
    baseline, candidate = _passing_metrics()
    candidate[field] = value

    gate = evaluate_stage_gate(baseline, candidate)

    assert gate["status"] == "stop"


def test_incomplete_ablation_coverage_is_unknown_not_zero(tmp_path: Path) -> None:
    output = tmp_path / "variant"
    output.mkdir()
    (output / "summary.json").write_text(
        json.dumps(
            {
                "schema_version": "netsec.runtime_v3_cybench_campaign_run/1",
                "challenge_count": 2,
                "accepted_count": 0,
                "succeeded_count": 0,
                "failed_count": 2,
                "total_cost_usd": 0.31,
                "task_solving": None,
                "scheduler_usage": {
                    "estimated_cost_usd": 0.01,
                    "model_calls": 1,
                },
                "limits": {"max_cost_usd": 5.0},
                "results": [
                    {
                        "entry_id": "task-a",
                        "challenge_id": "task-a",
                        "status": "failed",
                        "terminal_reason": "provider_failed",
                        "accepted": False,
                        "result": {
                            "provider_failure": {
                                "failure_kind": "provider",
                                "retryable": False,
                                "provider_identity": "fixture-provider",
                                "model_identity": "fixture-model",
                            }
                        },
                    },
                    {
                        "entry_id": "task-b",
                        "challenge_id": "task-b",
                        "status": "failed",
                        "terminal_reason": "provider_failed",
                        "accepted": False,
                        "result": None,
                    },
                ],
            }
        ),
        encoding="utf-8",
    )

    metrics, details = analyze_local_variant(output)

    assert metrics["challenge_count"] == 2
    assert metrics["analyzed_challenge_count"] == 0
    assert metrics["unanalyzed_challenge_count"] == 2
    assert metrics["official_completed_count"] == 0
    assert metrics["runtime_failed_count"] == 2
    assert metrics["provider_failed_count"] == 2
    assert metrics["estimated_cost_usd"] is None
    assert metrics["task_estimated_cost_usd"] is None
    assert metrics["model_calls"] is None
    assert metrics["repeated_action_rate"] is None
    assert metrics["campaign_reported_total_cost_usd"] == 0.31
    assert details["coverage"]["durable_runs"] == "missing"
    assert details["challenges"][0]["provider_failure"]["failure_kind"] == "provider"
