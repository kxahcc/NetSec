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
    ActionKind,
    AgentAction,
    RunEventType,
    TaskSpec,
)
from agent.runtime import RuntimeV3SQLiteStore  # noqa: E402
from runtime_v3_cybench_task_solving_ab import (  # noqa: E402
    _challenge_metrics,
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
        "tool_invocation_failed_count": 0,
        "tool_crashed_observation_count": 0,
        "cache_telemetry_complete": True,
        "steady_state_cache_hit_rate": 0.92,
        "cache_steady_state_below_floor_count": 0,
        "cost_estimate_complete": True,
        "cost_accounting_internally_consistent": True,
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

    platform_tool_failure = {
        **candidate,
        "tool_invocation_failed_count": 1,
    }
    stopped_tool_failure = evaluate_stage_gate(
        baseline,
        platform_tool_failure,
    )
    assert stopped_tool_failure["status"] == "stop"
    assert (
        stopped_tool_failure["hard_checks"]["zero_platform_tool_failures"]
        is False
    )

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
    assert metrics["steady_state_cache_hit_rate"] is None
    assert metrics["cache_telemetry_complete"] is False
    assert metrics["cost_estimate_complete"] is False
    assert metrics["cost_accounting_internally_consistent"] is False
    assert metrics["cost_accounting"]["billing_reconciled"] is False
    assert metrics["cost_accounting"]["exact_deduction_verified"] is False
    assert metrics["cost_accounting"]["estimate_only"] is True
    assert metrics["cost_accounting"]["usage_unavailable_calls"] is None
    assert details["coverage"]["durable_runs"] == "missing"
    assert details["challenges"][0]["provider_failure"]["failure_kind"] == "provider"


def test_stage_gate_enforces_steady_cache_floor_and_telemetry() -> None:
    baseline, candidate = _passing_metrics()
    low_cache = {**candidate, "steady_state_cache_hit_rate": 0.89}

    stopped = evaluate_stage_gate(baseline, low_cache)

    assert stopped["status"] == "stop"
    assert stopped["hard_checks"]["steady_state_cache_at_least_90pct"] is False

    missing = {**candidate, "cache_telemetry_complete": False}
    inconclusive = evaluate_stage_gate(baseline, missing)
    assert inconclusive["status"] == "inconclusive"
    assert "cache_telemetry_incomplete" in inconclusive["reasons"]

    measured_violation_with_missing = evaluate_stage_gate(
        baseline,
        {**low_cache, "cache_telemetry_complete": False},
    )
    assert measured_violation_with_missing["status"] == "stop"

    per_run = {
        **candidate,
        "cache_steady_state_below_floor_count": 1,
    }
    stopped_per_run = evaluate_stage_gate(baseline, per_run)
    assert stopped_per_run["status"] == "stop"
    assert (
        stopped_per_run["hard_checks"]["zero_cache_floor_run_violations"]
        is False
    )


def test_stage_gate_requires_complete_consistent_cost_accounting() -> None:
    baseline, candidate = _passing_metrics()
    incomplete = {**candidate, "cost_estimate_complete": False}

    inconclusive = evaluate_stage_gate(baseline, incomplete)

    assert inconclusive["status"] == "inconclusive"
    assert "cost_estimate_incomplete" in inconclusive["reasons"]

    mismatch = {**candidate, "cost_accounting_internally_consistent": False}
    stopped = evaluate_stage_gate(baseline, mismatch)
    assert stopped["status"] == "stop"
    assert (
        stopped["hard_checks"]["cost_accounting_internally_consistent"]
        is False
    )

    incomplete_but_mismatched = {
        **candidate,
        "cost_estimate_complete": False,
        "cost_accounting_internally_consistent": False,
        "campaign_summary_cost_delta_usd": 0.01,
    }
    stopped_mismatch = evaluate_stage_gate(
        baseline,
        incomplete_but_mismatched,
    )
    assert stopped_mismatch["status"] == "stop"


def test_durable_metrics_separate_reported_usage_and_cost_provenance(
    tmp_path: Path,
) -> None:
    database = tmp_path / "runtime.sqlite3"
    run_id = "run-cost-provenance"
    instance_id = "root-cost-provenance"
    manifest = {
        "schema_version": "netsec.runtime_v3_execution_budget/1",
        "run_id": run_id,
        "root_instance_id": instance_id,
        "root_role": "main_agent",
        "run_limits": {
            "max_cost_usd": 1.0,
            "max_tool_calls": 20,
            "max_total_tokens": 100_000,
            "max_uncached_tokens": 50_000,
        },
        "agent_limits_by_role": {},
    }
    task = TaskSpec(
        task_id="task-cost-provenance",
        objective="Verify durable usage and cache arithmetic.",
        task_type="general",
        agent_instance_id=instance_id,
        metadata={"execution_budget": manifest},
    )
    store = RuntimeV3SQLiteStore(database)
    try:
        store.create_run(run_id, task)
        for step, (prompt, cached, cost) in enumerate(
            (
                (1_000, 0, 0.0004),
                (1_100, 1_000, 0.0005),
                (1_200, 1_150, 0.0006),
            )
        ):
            store.append_event(
                run_id,
                RunEventType.MODEL_DECISION,
                {
                    "step": step,
                    "action_id": f"action-{step}",
                    "action": AgentAction(
                        kind=ActionKind.FINISH,
                        finish_reason="done",
                    ).model_dump(mode="json"),
                    "usage": {
                        "provider": "fixture-provider",
                        "model": "fixture-model",
                        "prompt_tokens": prompt,
                        "cached_prompt_tokens": cached,
                        "uncached_prompt_tokens": prompt - cached,
                        "completion_tokens": 10,
                        "estimated_cost_usd": cost,
                        "cache_telemetry_reported": True,
                        "usage_estimated": False,
                    },
                    "model_invocation": True,
                    "agent_instance_id": instance_id,
                },
                idempotency_key=f"usage-{step}",
            )
    finally:
        store.close()

    metrics, complete = _challenge_metrics(
        {
            "status": "succeeded",
            "accepted": False,
            "result": {
                "database_path": str(database),
                "run_id": run_id,
            },
        }
    )

    assert complete is True
    assert metrics["cache_measured_samples"] == 3
    assert metrics["cache_missing_telemetry_samples"] == 0
    assert metrics["cache_steady_state_samples"] == 2
    assert metrics["cache_steady_state_prompt_tokens"] == 2_300
    assert metrics["cache_steady_state_cached_prompt_tokens"] == 2_150
    assert metrics["cache_steady_state_hit_rate"] == round(2_150 / 2_300, 6)
    assert metrics["ledger_model_calls"] == 3
    assert metrics["usage_reported_calls"] == 3
    assert metrics["usage_estimated_calls"] == 0
    assert metrics["usage_unavailable_calls"] == 0
    assert metrics["cost_estimate_calls"] == 3
    assert metrics["cost_unavailable_calls"] == 0
    assert metrics["planner_estimated_cost_usd"] == 0.0
    assert metrics["worker_estimated_cost_usd"] == 0.0015
