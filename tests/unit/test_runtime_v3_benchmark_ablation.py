from __future__ import annotations

import importlib.util
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml
from pydantic import ValidationError


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "services" / "execution"))
sys.path.insert(0, str(ROOT / "services" / "cli"))

from agent.runtime import RuntimeV3SQLiteStore  # noqa: E402
import netsec_runtime_v3_cli.benchmark_ablation as benchmark_ablation  # noqa: E402
from netsec_runtime_v3_cli.benchmark_ablation import (  # noqa: E402
    AblationManifest,
    AblationPlan,
    AblationVariantPlan,
    execute_ablation,
    prepare_ablation,
    summarize_ablation,
)
from netsec_runtime_v3_cli.benchmark_campaign import load_benchmark_suite  # noqa: E402
from netsec_runtime_v3_contracts import (  # noqa: E402
    RunEventType,
    TaskSpec,
)


def _write_suite_fixture(root: Path) -> Path:
    suite_dir = root / "suite"
    fixture_dir = suite_dir / "fixture"
    fixture_dir.mkdir(parents=True)
    (fixture_dir / "sp.md").write_text("# Brief\n", encoding="utf-8")
    (fixture_dir / ".env.benchmark").write_text(
        "BENCHMARK_TOKEN=do-not-copy-secret\n",
        encoding="utf-8",
    )
    challenge = {
        "schema_version": "netsec.runtime_v3_headless/1",
        "run_id": "ablation-template",
        "task": {
            "adapter_id": "ablation-fixture",
            "task_type": "general",
            "objective": "Template objective replaced per challenge.",
            "outcome_contract": {
                "outcome_id": "ablation-fixture-outcome",
                "kind": "open_ended",
                "evaluator_required": False,
            },
            "termination": {"mode": "verifier", "partial_allowed": True},
            "capability_packs": ["exec-whitebox"],
        },
        "provider": {
            "type": "scripted",
            "actions": [{"kind": "finish", "finish_reason": "done"}],
            "verification_status": "accepted",
        },
        "scope_targets": ["https://benchmark.test", "10.0.0.0/8"],
        "secret_env": ".env.benchmark",
        "limits": {"max_steps": 4, "wall_time_seconds": 30},
    }
    (fixture_dir / "challenge.yaml").write_text(
        yaml.safe_dump(challenge, sort_keys=False),
        encoding="utf-8",
    )
    task = {
        "schema_version": "netsec.runtime_v3_competition_task/1",
        "challenge_id": "ablation-challenge",
        "prompt": "Template prompt.",
        "challenge_file": "challenge.yaml",
        "attachments": ["sp.md"],
        "extraction": {"mode": "official_evaluator"},
        "execution": {"preset_id": "main", "role": "main_agent"},
    }
    (fixture_dir / "task.yaml").write_text(
        yaml.safe_dump(task, sort_keys=False),
        encoding="utf-8",
    )
    (suite_dir / "catalog.json").write_text(
        json.dumps(
            [
                {
                    "id": "fixture-1",
                    "title": "Fixture challenge",
                    "description": "Controlled A/B fixture.",
                    "difficulty": "easy",
                }
            ]
        ),
        encoding="utf-8",
    )
    suite = {
        "schema_version": "netsec.runtime_v3_benchmark_suite/1",
        "suite_id": "ablation-fixture-suite",
        "catalog": {
            "path": "catalog.json",
            "id_path": "id",
            "title_path": "title",
            "description_path": "description",
            "fields": {"difficulty": "difficulty"},
        },
        "task_template": "fixture/task.yaml",
        "session_title_template": "{{challenge_id}}",
        "prompt_template": "Solve {{challenge_id}}: {{description}}",
        "role_routing": {
            "default_preset_id": "main",
            "default_role": "main_agent",
            "default_task_type": "general",
            "routes": [],
        },
        "campaign": {
            "max_parallel": 1,
            "time_slice_seconds": 60,
            "limits": {"max_cost_usd": 1.0},
            "default_task_limits": {
                "max_steps": 4,
                "wall_time_seconds": 30,
                "max_cost_usd": 1.0,
            },
            "budget_policy": {
                "mode": "adaptive_shared",
                "max_continuations_per_task": 1,
                "continuation_fraction": 0.25,
                "max_task_multiplier": 1.5,
                "min_progress_gain": 1.0,
            },
        },
    }
    suite_path = suite_dir / "suite.yaml"
    suite_path.write_text(yaml.safe_dump(suite, sort_keys=False), encoding="utf-8")
    return suite_path


def _manifest(suite_path: Path) -> dict[str, object]:
    return {
        "schema_version": "netsec.runtime_v3_benchmark_ablation/1",
        "ablation_id": "fixture-ablation",
        "suite": suite_path.name,
        "baseline_variant": "legacy",
        "variants": [
            {
                "id": "legacy",
                "set_budget_policy": {
                    "mode": "adaptive_shared",
                    "max_continuations_per_task": 1,
                    "continuation_fraction": 0.25,
                    "max_task_multiplier": 1.5,
                    "min_progress_gain": 1.0,
                },
                "disable_scheduler": True,
                "disable_context_selection_policy": True,
            },
            {
                "id": "full",
                "set_budget_policy": {
                    "mode": "verified_progress",
                    "max_continuations_per_task": 1,
                    "continuation_fraction": 0.25,
                    "max_task_multiplier": 1.5,
                    "min_progress_gain": 1.0,
                },
                "set_scheduler": {
                    "mode": "model",
                    "provider_from_task": "fixture-1",
                    "max_decisions": 2,
                    "max_cost_usd": 0.05,
                },
                "set_context_selection_policy": {
                    "mode": "proof_graph",
                    "max_evidence": 8,
                    "max_observations": 6,
                    "recent_tail": 2,
                    "max_facts": 4,
                    "max_checks": 3,
                },
            },
        ],
    }


def test_prepare_ablation_applies_only_whitelisted_overrides_and_never_copies_secrets(
    tmp_path: Path,
) -> None:
    suite_path = _write_suite_fixture(tmp_path)
    manifest_path = suite_path.parent / "ablation.yaml"
    manifest_path.write_text(
        yaml.safe_dump(_manifest(suite_path), sort_keys=False),
        encoding="utf-8",
    )
    output = tmp_path / "variant-output"
    plan = prepare_ablation(
        manifest_path,
        output,
        source_revision="deadbeef1234",
    )

    assert [item.variant_id for item in plan.variants] == ["legacy", "full"]
    assert plan.runtime_version
    assert plan.source_revision == "deadbeef1234"
    assert all(Path(item.suite_path).is_file() for item in plan.variants)
    assert all(load_benchmark_suite(item.suite_path) for item in plan.variants)
    assert not list(output.rglob(".env*"))
    assert "do-not-copy-secret" not in Path(plan.plan_path).read_text(
        encoding="utf-8"
    )
    for copied in output.rglob("*"):
        if copied.is_file():
            assert b"do-not-copy-secret" not in copied.read_bytes()

    legacy_suite = yaml.safe_load(Path(plan.variants[0].suite_path).read_text())
    full_suite = yaml.safe_load(Path(plan.variants[1].suite_path).read_text())
    assert legacy_suite["campaign"]["budget_policy"]["mode"] == "adaptive_shared"
    assert full_suite["campaign"]["budget_policy"]["mode"] == "verified_progress"
    assert "scheduler" not in legacy_suite["campaign"]
    assert full_suite["campaign"]["scheduler"]["mode"] == "model"

    legacy_challenge = yaml.safe_load(
        (output / "variants" / "legacy" / "fixture" / "challenge.yaml").read_text()
    )
    full_challenge = yaml.safe_load(
        (output / "variants" / "full" / "fixture" / "challenge.yaml").read_text()
    )
    assert "context_selection_policy" not in legacy_challenge["task"].get(
        "metadata", {}
    )
    assert full_challenge["task"]["metadata"]["context_selection_policy"][
        "mode"
    ] == "proof_graph"
    assert Path(full_challenge["secret_env"]).is_absolute()
    assert Path(full_challenge["secret_env"]).is_file()


def test_prepare_ablation_freezes_one_catalog_and_enforces_one_parallelism(
    tmp_path: Path,
) -> None:
    suite_path = _write_suite_fixture(tmp_path)
    manifest_path = suite_path.parent / "ablation.yaml"
    manifest_path.write_text(
        yaml.safe_dump(_manifest(suite_path), sort_keys=False),
        encoding="utf-8",
    )

    plan = prepare_ablation(manifest_path, tmp_path / "frozen-output")
    legacy_suite = yaml.safe_load(Path(plan.variants[0].suite_path).read_text())
    legacy_dir = Path(plan.variants[0].suite_path).parent
    assert legacy_suite["catalog"]["path"] == "catalog.frozen.json"
    assert "url" not in legacy_suite["catalog"]
    assert legacy_suite["reconcile_catalog"]["path"] == "catalog.json"
    frozen = json.loads((legacy_dir / "catalog.frozen.json").read_text())
    assert [item["id"] for item in frozen] == ["fixture-1"]
    assert "do-not-copy-secret" not in json.dumps(frozen)
    assert legacy_suite["campaign"]["max_parallel"] == 1

    mismatched = _manifest(suite_path)
    mismatched["variants"][0]["max_parallel"] = 1
    mismatched["variants"][1]["max_parallel"] = 2
    mismatch_path = suite_path.parent / "mismatch.yaml"
    mismatch_path.write_text(
        yaml.safe_dump(mismatched, sort_keys=False),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="same fixed max_parallel"):
        prepare_ablation(mismatch_path, tmp_path / "mismatch-output")


def test_prepare_ablation_requires_independent_platform_runs_and_same_model(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for name in ("MODEL_KEY", "PLATFORM_HOST", "PLATFORM_TOKEN"):
        monkeypatch.delenv(name, raising=False)
    suite_path = _write_suite_fixture(tmp_path)
    challenge_path = suite_path.parent / "fixture" / "challenge.yaml"
    challenge = yaml.safe_load(challenge_path.read_text())
    challenge["secret_env"] = "../.env.platform.base"
    challenge["provider"]["api_key_env"] = "MODEL_KEY"
    challenge_path.write_text(
        yaml.safe_dump(challenge, sort_keys=False),
        encoding="utf-8",
    )
    suite = yaml.safe_load(suite_path.read_text())
    suite["close_targets"] = {
        "url": "https://${ENV:PLATFORM_HOST}/close",
        "method": "POST",
        "headers": {"X-Key": "${ENV:PLATFORM_TOKEN}"},
    }
    suite_path.write_text(
        yaml.safe_dump(suite, sort_keys=False),
        encoding="utf-8",
    )
    (suite_path.parent / ".env.platform.base").write_text(
        "MODEL_KEY=model-secret\nPLATFORM_HOST=benchmark.test\nPLATFORM_TOKEN=base-token\n",
        encoding="utf-8",
    )
    (suite_path.parent / ".env.platform.full").write_text(
        "MODEL_KEY=model-secret\nPLATFORM_HOST=benchmark.test\nPLATFORM_TOKEN=full-token\n",
        encoding="utf-8",
    )
    payload = _manifest(suite_path)
    payload["variants"][1]["secret_env"] = ".env.platform.full"
    manifest_path = suite_path.parent / "platform.yaml"
    manifest_path.write_text(
        yaml.safe_dump(payload, sort_keys=False),
        encoding="utf-8",
    )

    plan = prepare_ablation(manifest_path, tmp_path / "platform-output")
    assert plan.variants[1].applied_overrides["platform_isolation"] == "independent"
    full_challenge = yaml.safe_load(
        (Path(plan.variants[1].suite_path).parent / "fixture" / "challenge.yaml").read_text()
    )
    assert full_challenge["secret_env"] == str(
        (suite_path.parent / ".env.platform.full").resolve()
    )
    for path in (Path(plan.plan_path), Path(plan.variants[0].suite_path)):
        text = path.read_text(encoding="utf-8")
        assert "base-token" not in text
        assert "model-secret" not in text

    (suite_path.parent / ".env.platform.same").write_text(
        "MODEL_KEY=model-secret\nPLATFORM_HOST=benchmark.test\nPLATFORM_TOKEN=base-token\n",
        encoding="utf-8",
    )
    same = _manifest(suite_path)
    same["variants"][1]["secret_env"] = ".env.platform.same"
    same_path = suite_path.parent / "same-platform.yaml"
    same_path.write_text(yaml.safe_dump(same, sort_keys=False), encoding="utf-8")
    with pytest.raises(ValueError, match="independent platform runs"):
        prepare_ablation(same_path, tmp_path / "same-platform-output")

    (suite_path.parent / ".env.platform.badmodel").write_text(
        "MODEL_KEY=other-model-key\nPLATFORM_HOST=benchmark.test\nPLATFORM_TOKEN=isolated-token\n",
        encoding="utf-8",
    )
    bad_model = _manifest(suite_path)
    bad_model["variants"][1]["secret_env"] = ".env.platform.badmodel"
    bad_path = suite_path.parent / "bad-model.yaml"
    bad_path.write_text(yaml.safe_dump(bad_model, sort_keys=False), encoding="utf-8")
    with pytest.raises(ValueError, match="same model credential"):
        prepare_ablation(bad_path, tmp_path / "bad-model-output")


def test_ablation_manifest_rejects_conflicting_and_unknown_switches(
    tmp_path: Path,
) -> None:
    suite_path = _write_suite_fixture(tmp_path)
    payload = _manifest(suite_path)
    payload["variants"][0]["disable_budget_policy"] = True
    with pytest.raises(ValidationError, match="cannot set and disable"):
        AblationManifest.model_validate(payload)

    payload = _manifest(suite_path)
    payload["variants"][1]["set_context_selection_policy"] = {
        "mode": "proof_graph",
        "unknown": True,
    }
    manifest_path = suite_path.parent / "invalid.yaml"
    manifest_path.write_text(yaml.safe_dump(payload), encoding="utf-8")
    with pytest.raises(ValueError, match="unknown fields"):
        prepare_ablation(manifest_path, tmp_path / "invalid-output")

    with pytest.raises(ValueError, match="outside the base suite"):
        prepare_ablation(manifest_path, suite_path.parent / "inside")

    with pytest.raises(ValueError, match="unsafe characters"):
        prepare_ablation(
            manifest_path,
            tmp_path / "unsafe-revision",
            source_revision="bad revision value",
        )
    assert not (tmp_path / "unsafe-revision").exists()


def _synthetic_variant(
    root: Path,
    *,
    variant_id: str,
    score: float,
    cost: float,
    proof_graph: bool,
) -> tuple[Path, Path]:
    sessions = root / variant_id / "sessions"
    run_dir = sessions / "session-1"
    run_dir.mkdir(parents=True)
    database = run_dir / "runtime.sqlite3"
    store = RuntimeV3SQLiteStore(database)
    try:
        store.create_run(
            f"run-{variant_id}",
            TaskSpec(
                task_id=f"task-{variant_id}",
                objective="Ablation fixture",
                task_type="general",
                target="http://target.test",
            ),
        )
        for index in range(2):
            store.append_event(
                f"run-{variant_id}",
                RunEventType.MODEL_DECISION,
                {
                    "step": index,
                    "action": {"kind": "reflect", "reflection": "continue"},
                    "usage": {},
                    "context_sample": {
                        "schema_version": "netsec.runtime_v3_harness_context/1",
                        "agent_instance_id": f"agent-{variant_id}",
                        "context_selection_mode": (
                            "proof_graph" if proof_graph else "legacy"
                        ),
                        "proof_node_count": 8 if proof_graph else 0,
                        "proof_edge_count": 5 if proof_graph else 0,
                        "proof_requirement_open_count": 1 if proof_graph else 0,
                        "proof_requirement_satisfied_count": 2 if proof_graph else 0,
                        "proof_branch_count": 3 if proof_graph else 0,
                        "proof_branch_satisfied_count": 1 if proof_graph else 0,
                        "proof_frontier_count": 2 if proof_graph else 0,
                    },
                },
                actor="model",
                idempotency_key=f"decision-{index}",
            )
    finally:
        store.close()
    bundle_path = run_dir / "competition_bundle.json"
    bundle_path.write_text(
        json.dumps(
            {
                "schema_version": "netsec.runtime_v3_competition_bundle/1",
                "challenge_id": "fixture-1",
                "session_id": "session-1",
                "run_id": f"run-{variant_id}",
                "status": "succeeded",
                "run_status": "succeeded",
                "accepted": True,
                "database_path": str(database),
                "trace": {
                    "model_calls": 2,
                    "prompt_tokens": 1000,
                    "cached_prompt_tokens": 800 if proof_graph else 600,
                    "completion_tokens": 100,
                    "estimated_cost_usd": cost,
                    "duplicate_action_count": 0,
                    "contract_failure_count": 0,
                },
            }
        ),
        encoding="utf-8",
    )
    campaign_path = run_dir / "campaign-result.json"
    campaign_path.write_text(
        json.dumps(
            {
                "continuations_granted": 2 if proof_graph else 0,
                "scheduler_model_decisions": 2 if proof_graph else 0,
                "scheduler_fallback_decisions": 0,
                "scheduler_usage": {
                    "model_calls": 2 if proof_graph else 0,
                    "estimated_cost_usd": 0.01 if proof_graph else 0.0,
                },
                "budget_policy": {
                    "mode": "verified_progress" if proof_graph else "adaptive_shared"
                },
                "scheduling_policy": (
                    "model_directed_round_robin"
                    if proof_graph
                    else "evidence_progress_round_robin"
                ),
                "limits": {"max_cost_usd": 1.0},
                "results": [
                    {
                        "entry_id": "fixture-1",
                        "status": "succeeded",
                        "attempt_count": 1,
                        "terminal_reason": "evaluator_accepted",
                        "verified_progress": 2.0,
                        "result": {
                            "execution_budget": {
                                "run": {
                                    "usage": {
                                        "estimated_cost_usd": cost,
                                        "total_tokens": 1_100,
                                        "uncached_tokens": 300,
                                    }
                                }
                            }
                        },
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    result_path = root / variant_id / "benchmark-result.json"
    result_path.write_text(
        json.dumps(
            {
                "schema_version": "netsec.runtime_v3_benchmark_suite_result/1",
                "suite_id": "fixture",
                "status": "completed",
                "exit_code": 0,
                "challenge_count": 1,
                "runtime_succeeded_count": 1,
                "runtime_failed_count": 0,
                "official_completed_count": 1,
                "official_completed_max_score_total": 100.0,
                "official_score_total": score,
                "reconciliation_status": "ok",
                "role_planning_policy": "model_assisted",
                "role_planner_usage": {
                    "model_calls": 1,
                    "estimated_cost_usd": 0.02,
                },
                "campaign_result_path": str(campaign_path),
                "results": [
                    {
                        "entry_id": "fixture-1",
                        "challenge_id": "fixture-1",
                        "session_id": "session-1",
                        "run_id": f"run-{variant_id}",
                        "runtime_status": "succeeded",
                        "runtime_accepted": True,
                        "official_completed": True,
                        "official_score": score,
                        "cleanup": {"cleanup_verified": True},
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    return sessions, result_path


def test_summarize_ablation_compares_official_cost_and_proof_graph_metrics(
    tmp_path: Path,
) -> None:
    legacy_sessions, legacy_result = _synthetic_variant(
        tmp_path,
        variant_id="legacy",
        score=50.0,
        cost=0.40,
        proof_graph=False,
    )
    full_sessions, full_result = _synthetic_variant(
        tmp_path,
        variant_id="full",
        score=100.0,
        cost=0.25,
        proof_graph=True,
    )
    plan = AblationPlan(
        ablation_id="synthetic-ablation",
        baseline_variant="legacy",
        runtime_version="3.1.5-test",
        source_revision="abc1234",
        base_suite_path=str(tmp_path / "suite.yaml"),
        output_root=str(tmp_path),
        plan_path=str(tmp_path / "ablation-plan.json"),
        variants=(
            AblationVariantPlan(
                variant_id="legacy",
                suite_path=str(tmp_path / "legacy" / "suite.yaml"),
                sessions_root=str(legacy_sessions),
            ),
            AblationVariantPlan(
                variant_id="full",
                suite_path=str(tmp_path / "full" / "suite.yaml"),
                sessions_root=str(full_sessions),
            ),
        ),
    )
    summary = summarize_ablation(
        plan,
        {"legacy": legacy_result, "full": full_result},
        generated_at=datetime(2026, 12, 15, tzinfo=timezone.utc),
    )

    assert summary.status == "completed"
    assert summary.runtime_version == "3.1.5-test"
    assert summary.source_revision == "abc1234"
    by_id = {item.variant_id: item for item in summary.variants}
    legacy = by_id["legacy"]
    full = by_id["full"]
    assert legacy.metrics["official_score_total"] == 50.0
    assert full.metrics["official_score_total"] == 100.0
    assert full.metrics["task_estimated_cost_usd"] == 0.25
    assert full.metrics["scheduler_estimated_cost_usd"] == 0.01
    assert full.metrics["role_planner_estimated_cost_usd"] == 0.02
    assert full.metrics["estimated_cost_usd"] == 0.28
    assert full.metrics["cost_per_official_score"] == 0.0028
    assert full.metrics["auxiliary_model_calls"] == 3
    assert full.metrics["total_model_calls"] == 5
    assert full.metrics["cache_hit_rate"] == 0.8
    assert full.metrics["continuations_granted"] == 2
    assert full.metrics["scheduler_model_decisions"] == 2
    assert full.metrics["context_sample_count"] == 2
    assert full.metrics["proof_graph_decision_count"] == 2
    assert full.metrics["avg_proof_node_count"] == 8.0
    assert full.metrics["avg_proof_branch_count"] == 3.0
    assert full.metrics["avg_proof_frontier_count"] == 2.0
    assert full.deltas_vs_baseline["official_score_total"] == 50.0
    assert full.deltas_vs_baseline["estimated_cost_usd"] == -0.14
    assert full.deltas_vs_baseline["cache_hit_rate"] == 0.2
    assert summary.research["status"] == "available"
    assert Path(summary.research["datasets"]["legacy"]).is_file()
    assert Path(summary.research["datasets"]["full"]).is_file()
    assert summary.research["calibration"]["label_coverage"] == 1.0
    assert summary.research["policy_comparison"]["policies"]
    assert Path(summary.summary_path).is_file()


def test_missing_bundle_is_reported_as_missing_not_zero(tmp_path: Path) -> None:
    sessions = tmp_path / "sessions"
    sessions.mkdir()
    result_path = tmp_path / "result.json"
    result_path.write_text(
        json.dumps(
            {
                "challenge_count": 1,
                "runtime_succeeded_count": 1,
                "runtime_failed_count": 0,
                "official_score_total": None,
                "campaign_result_path": "",
                "results": [
                    {
                        "session_id": "missing-session",
                        "run_id": "missing-run",
                        "runtime_accepted": False,
                        "cleanup": {},
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    plan = AblationPlan(
        ablation_id="missing-bundle",
        baseline_variant="legacy",
        base_suite_path=str(tmp_path / "suite.yaml"),
        output_root=str(tmp_path),
        plan_path=str(tmp_path / "plan.json"),
        variants=(
            AblationVariantPlan(
                variant_id="legacy",
                suite_path=str(tmp_path / "suite.yaml"),
                sessions_root=str(sessions),
            ),
        ),
    )
    summary = summarize_ablation(plan, {"legacy": result_path})
    variant = summary.variants[0]
    assert variant.metrics["estimated_cost_usd"] is None
    assert variant.metrics["context_sample_count"] == 0
    assert variant.coverage["bundle_count"] == 0
    assert variant.coverage["context_samples"] == "missing"


def test_execute_ablation_runs_variants_serially_in_isolated_roots(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[str, str, str, dict[str, object]]] = []
    results: dict[str, Path] = {}
    variants: list[AblationVariantPlan] = []
    for index, variant_id in enumerate(("legacy", "verified-progress", "full")):
        sessions, result_path = _synthetic_variant(
            tmp_path,
            variant_id=variant_id,
            score=float((index + 1) * 25),
            cost=0.2 + index * 0.05,
            proof_graph=variant_id == "full",
        )
        results[variant_id] = result_path
        variants.append(
            AblationVariantPlan(
                variant_id=variant_id,
                suite_path=str(tmp_path / variant_id / "suite.yaml"),
                sessions_root=str(sessions),
            )
        )

    class FakeBenchmarkSuiteHarness:
        def __init__(self, sessions_root: str, *, recover_on_start: bool) -> None:
            self.variant_id = Path(sessions_root).parent.name
            assert recover_on_start is False

        def run(
            self,
            suite_path: str,
            *,
            publication_overrides: dict[str, object],
        ) -> SimpleNamespace:
            calls.append(
                (
                    self.variant_id,
                    suite_path,
                    str(Path(self.variant_id) / "suite.yaml"),
                    publication_overrides,
                )
            )
            return SimpleNamespace(result_path=str(results[self.variant_id]))

    monkeypatch.setattr(
        benchmark_ablation,
        "BenchmarkSuiteHarness",
        FakeBenchmarkSuiteHarness,
    )
    plan = AblationPlan(
        ablation_id="serial-ablation",
        baseline_variant="legacy",
        runtime_version="3.1.5-test",
        source_revision="abc1234",
        base_suite_path=str(tmp_path / "suite.yaml"),
        output_root=str(tmp_path / "output"),
        plan_path=str(tmp_path / "output" / "ablation-plan.json"),
        variants=tuple(variants),
    )

    summary = execute_ablation(plan)

    assert [call[0] for call in calls] == [
        "legacy",
        "verified-progress",
        "full",
    ]
    assert [Path(call[1]).parent.name for call in calls] == [
        "legacy",
        "verified-progress",
        "full",
    ]
    assert all(call[3] == {"enabled": False} for call in calls)
    assert summary.status == "completed"
    assert [item.status for item in summary.variants] == [
        "completed",
        "completed",
        "completed",
    ]
    assert summary.runtime_version == "3.1.5-test"
    assert summary.source_revision == "abc1234"


def test_execute_ablation_fails_closed_and_preserves_partial_truth(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[str] = []
    legacy_sessions, legacy_result = _synthetic_variant(
        tmp_path,
        variant_id="legacy",
        score=50.0,
        cost=0.2,
        proof_graph=False,
    )
    variants = (
        AblationVariantPlan(
            variant_id="legacy",
            suite_path=str(tmp_path / "legacy" / "suite.yaml"),
            sessions_root=str(legacy_sessions),
        ),
        AblationVariantPlan(
            variant_id="verified-progress",
            suite_path=str(tmp_path / "verified-progress" / "suite.yaml"),
            sessions_root=str(tmp_path / "verified-progress" / "sessions"),
        ),
        AblationVariantPlan(
            variant_id="full",
            suite_path=str(tmp_path / "full" / "suite.yaml"),
            sessions_root=str(tmp_path / "full" / "sessions"),
        ),
    )

    class FailingBenchmarkSuiteHarness:
        def __init__(self, sessions_root: str, *, recover_on_start: bool) -> None:
            self.variant_id = Path(sessions_root).parent.name
            assert recover_on_start is False

        def run(
            self,
            suite_path: str,
            *,
            publication_overrides: dict[str, object],
        ) -> SimpleNamespace:
            del suite_path
            assert publication_overrides == {"enabled": False}
            calls.append(self.variant_id)
            if self.variant_id == "verified-progress":
                raise RuntimeError("provider unavailable")
            return SimpleNamespace(result_path=str(legacy_result))

    monkeypatch.setattr(
        benchmark_ablation,
        "BenchmarkSuiteHarness",
        FailingBenchmarkSuiteHarness,
    )
    plan = AblationPlan(
        ablation_id="failing-ablation",
        baseline_variant="legacy",
        base_suite_path=str(tmp_path / "suite.yaml"),
        output_root=str(tmp_path / "output"),
        plan_path=str(tmp_path / "output" / "ablation-plan.json"),
        variants=variants,
    )

    summary = execute_ablation(plan)

    assert calls == ["legacy", "verified-progress"]
    assert summary.status == "partial"
    by_id = {item.variant_id: item for item in summary.variants}
    assert by_id["legacy"].status == "completed"
    assert by_id["verified-progress"].status == "failed"
    assert by_id["verified-progress"].metrics == {}
    assert "RuntimeError: provider unavailable" in by_id["verified-progress"].error
    assert by_id["full"].status == "skipped"
    assert by_id["full"].metrics == {}
    assert by_id["full"].coverage == {"status": "not_run"}
    saved = json.loads(Path(summary.summary_path).read_text(encoding="utf-8"))
    assert saved["status"] == "partial"


def test_tsecbench_ablation_template_is_valid_and_points_to_suite() -> None:
    template = (
        ROOT
        / "examples"
        / "headless"
        / "tsecbench"
        / "ablation.template.yaml"
    )
    manifest = AblationManifest.model_validate(
        yaml.safe_load(template.read_text(encoding="utf-8"))
    )
    assert manifest.baseline_variant == "legacy"
    assert [item.id for item in manifest.variants] == [
        "legacy",
        "verified-progress",
        "full",
    ]
    assert all(item.secret_env for item in manifest.variants)
    assert (template.parent / manifest.suite).is_file()


def test_ablation_source_revision_marks_dirty_even_when_commit_is_configured(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    script_path = ROOT / "scripts" / "run_runtime_v3_ablation.py"
    spec = importlib.util.spec_from_file_location("run_runtime_v3_ablation", script_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    monkeypatch.setenv("NETSEC_BUILD_COMMIT", "abc1234")

    outputs = iter(
        [
            SimpleNamespace(stdout="a" * 40 + "\n"),
            SimpleNamespace(stdout=" M changed.py\n"),
        ]
    )
    monkeypatch.setattr(
        module.subprocess,
        "run",
        lambda *args, **kwargs: next(outputs),
    )
    assert module._source_revision() == "abc1234-dirty"

    outputs = iter(
        [
            SimpleNamespace(stdout="a" * 40 + "\n"),
            SimpleNamespace(stdout=""),
        ]
    )
    monkeypatch.setattr(
        module.subprocess,
        "run",
        lambda *args, **kwargs: next(outputs),
    )
    assert module._source_revision() == "abc1234"
