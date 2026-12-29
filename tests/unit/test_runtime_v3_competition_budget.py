from __future__ import annotations

import sys
from pathlib import Path

import pytest
import yaml


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "services" / "cli"))

from agent.runtime import RuntimeV3SQLiteStore  # noqa: E402
from netsec_runtime_v3_contracts import RunEventType, TaskSpec  # noqa: E402
from netsec_runtime_v3_cli.challenge_session import ChallengeSessionManager  # noqa: E402
from netsec_runtime_v3_cli.competition_budget import (  # noqa: E402
    CampaignBudgetPool,
    CompetitionBudgetPolicy,
)
from netsec_runtime_v3_cli.competition_campaign import (  # noqa: E402
    CompetitionCampaignHarness,
    load_competition_campaign,
)
from netsec_runtime_v3_cli.competition_results import CompetitionRunResult  # noqa: E402
from netsec_runtime_v3_cli.headless_budget import persisted_budget_state  # noqa: E402


def _write_entry(root: Path, entry_id: str) -> Path:
    directory = root / entry_id
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "challenge.yaml").write_text(
        yaml.safe_dump(
            {
                "schema_version": "netsec.runtime_v3_headless/1",
                "run_id": f"{entry_id}-run",
                "task": {
                    "adapter_id": f"{entry_id}-adapter",
                    "task_type": "benchmark",
                    "objective": "Exercise campaign budget pooling.",
                    "outcome_contract": {
                        "outcome_id": f"{entry_id}-outcome",
                        "kind": "benchmark",
                        "evaluator_required": True,
                    },
                    "evaluator": {
                        "evaluator_id": f"{entry_id}-evaluator",
                        "submission": {"url": "https://oracle.test/submit"},
                        "scope_targets": ["https://oracle.test"],
                    },
                    "termination": {
                        "mode": "evaluator",
                        "partial_allowed": True,
                    },
                },
                "provider": {
                    "type": "scripted",
                    "actions": [],
                    "verification_status": "accepted",
                    "evaluator_status": "accepted",
                },
                "limits": {
                    "max_steps": 4,
                    "wall_time_seconds": 30,
                    "max_cost_usd": 0.12,
                },
            }
        ),
        encoding="utf-8",
    )
    task = directory / "task.yaml"
    task.write_text(
        yaml.safe_dump(
            {
                "schema_version": "netsec.runtime_v3_competition_task/1",
                "challenge_id": f"{entry_id}-challenge",
                "prompt": "Run the bounded task.",
                "challenge_file": "challenge.yaml",
                "extraction": {"mode": "official_evaluator"},
            }
        ),
        encoding="utf-8",
    )
    return task


def _write_campaign(tmp_path: Path, *, total_cost: float = 0.20) -> Path:
    _write_entry(tmp_path, "first")
    _write_entry(tmp_path, "second")
    path = tmp_path / "campaign.yaml"
    path.write_text(
        yaml.safe_dump(
            {
                "schema_version": "netsec.runtime_v3_competition_campaign/1",
                "campaign_id": "pooled-campaign",
                "max_parallel": 1,
                "wall_time_seconds": 30,
                "time_slice_seconds": 5,
                "pending_retry_seconds": 0.01,
                "limits": {
                    "max_cost_usd": total_cost,
                    "max_total_tokens": 300_000,
                    "max_uncached_tokens": 150_000,
                    "max_tool_calls": 80,
                },
                "budget_policy": {
                    "mode": "adaptive_shared",
                    "max_continuations_per_task": 2,
                    "continuation_fraction": 0.5,
                    "max_task_multiplier": 2.0,
                    "min_progress_gain": 1.0,
                },
                "tasks": [
                    {"id": "first", "task": "first/task.yaml"},
                    {"id": "second", "task": "second/task.yaml"},
                ],
            }
        ),
        encoding="utf-8",
    )
    return path


def _snapshot(cost: float, *, total_tokens: int = 2000) -> dict:
    return {
        "run": {
            "limits": {"max_cost_usd": 999.0},
            "usage": {
                "estimated_cost_usd": cost,
                "total_tokens": total_tokens,
                "uncached_tokens": total_tokens,
                "tool_calls": 2,
            },
        }
    }


def test_shared_pool_uses_max_min_fair_initial_allocations() -> None:
    pool = CampaignBudgetPool(
        policy=CompetitionBudgetPolicy(),
        campaign_limits={
            "max_cost_usd": 0.29,
            "max_total_tokens": 10,
            "max_uncached_tokens": 10,
            "max_tool_calls": 10,
        },
        task_caps={
            "small": {
                "max_cost_usd": 0.12,
                "max_total_tokens": 4,
                "max_uncached_tokens": 4,
                "max_tool_calls": 4,
            },
            "large": {
                "max_cost_usd": 0.20,
                "max_total_tokens": 20,
                "max_uncached_tokens": 20,
                "max_tool_calls": 20,
            },
        },
        scheduler_reserve={"max_cost_usd": 0.01},
    )

    assert pool.initial_allocations["small"]["max_cost_usd"] == 0.12
    assert pool.initial_allocations["large"]["max_cost_usd"] == 0.16
    assert pool.initial_allocations["small"]["max_total_tokens"] == 4
    assert pool.initial_allocations["large"]["max_total_tokens"] == 6


def test_shared_pool_requires_progress_released_allocation_and_bounded_grant() -> None:
    pool = CampaignBudgetPool(
        policy=CompetitionBudgetPolicy(
            max_continuations_per_task=2,
            continuation_fraction=0.5,
            max_task_multiplier=2.0,
            min_progress_gain=1.0,
        ),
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
    pool.record_usage("first", _snapshot(0.05, total_tokens=50_000))
    pool.record_usage("second", _snapshot(0.05, total_tokens=50_000))

    assert pool.extension_for(
        "second",
        active_entry_ids={"first", "second"},
        progress_gain=2.0,
        exhausted_fields=("max_cost_usd",),
    ) is None
    assert pool.extension_for(
        "second",
        active_entry_ids={"first", "second"},
        progress_gain=0.5,
        exhausted_fields=("max_cost_usd",),
    ) is None

    extension = pool.extension_for(
        "second",
        active_entry_ids={"second"},
        progress_gain=2.0,
        exhausted_fields=("max_cost_usd",),
    )

    assert extension is not None
    assert extension["previous"]["max_cost_usd"] == 0.10
    assert extension["granted"]["max_cost_usd"] == 0.05
    assert extension["effective"]["max_cost_usd"] == 0.15
    record = pool.apply_extension(extension, active_entry_ids={"second"})
    assert record["pool_remaining"]["max_cost_usd"] == 0.0
    assert pool.continuation_counts["second"] == 1


def test_campaign_auto_continues_progressing_budget_exhausted_task_on_same_run(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    campaign_path = _write_campaign(tmp_path)
    calls: list[tuple[str, bool, float | None]] = []

    def fake_run(
        self,
        task_path,
        *,
        session_id="",
        resume=False,
        limit_overrides=None,
    ):
        del task_path
        session_dir = self.sessions.root / session_id
        session_dir.mkdir(parents=True, exist_ok=True)
        (session_dir / "session.json").write_text("{}", encoding="utf-8")
        entry = session_id.rsplit("-", 1)[-1]
        cost = limit_overrides.max_cost_usd if limit_overrides is not None else None
        calls.append((session_id, bool(resume), cost))
        attempt = sum(1 for item in calls if item[0] == session_id)
        if entry == "first" and attempt == 1:
            return CompetitionRunResult(
                challenge_id="first-challenge",
                session_id=session_id,
                status="partial",
                accepted=False,
                answer="",
                exit_code=10,
                target="",
                database_path="",
                result_path="",
                report_path="",
                artifact_paths=(),
                attachment_paths=(),
                run_id="stable-first-run",
                terminal_reason="budget_exhausted",
                execution_budget=_snapshot(0.10),
                budget_exhausted_fields=("max_cost_usd",),
            )
        if entry == "second":
            return CompetitionRunResult(
                challenge_id="second-challenge",
                session_id=session_id,
                status="succeeded",
                accepted=True,
                answer="FLAG{second}",
                exit_code=0,
                target="",
                database_path="",
                result_path="",
                report_path="",
                artifact_paths=(),
                attachment_paths=(),
                run_id="second-run",
                terminal_reason="evaluator_accepted",
                execution_budget=_snapshot(0.05, total_tokens=50_000),
            )
        return CompetitionRunResult(
            challenge_id="first-challenge",
            session_id=session_id,
            status="succeeded",
            accepted=True,
            answer="FLAG{first}",
            exit_code=0,
            target="",
            database_path="",
            result_path="",
            report_path="",
            artifact_paths=(),
            attachment_paths=(),
            run_id="stable-first-run",
            terminal_reason="evaluator_accepted",
            execution_budget=_snapshot(0.13),
        )

    monkeypatch.setattr(
        "netsec_runtime_v3_cli.competition_campaign.CompetitionHarness.run",
        fake_run,
    )
    monkeypatch.setattr(
        "netsec_runtime_v3_cli.competition_campaign._progress_score",
        lambda outcome: 5.0 if outcome.session_id.endswith("-first") else 0.0,
    )
    manager = ChallengeSessionManager(
        tmp_path / "sessions",
        max_workers=1,
        recover_on_start=False,
    )
    try:
        result = CompetitionCampaignHarness(manager).run(campaign_path)
    finally:
        manager.close()

    assert [call[0] for call in calls].count("pooled-campaign-first") == 2
    assert calls[0][2] == 0.10
    assert calls[1][2] == 0.10
    assert calls[2][1] is True
    assert calls[2][2] == 0.15
    assert result.accepted_count == 2
    assert result.continuations_granted == 1
    assert len(result.continuations) == 1
    grant = result.continuations[0]
    assert grant.entry_id == "first"
    assert grant.previous["max_cost_usd"] == 0.10
    assert grant.granted["max_cost_usd"] == 0.05
    assert grant.effective["max_cost_usd"] == 0.15
    assert result.results[0].continuation_count == 1


def test_campaign_does_not_renew_stalled_or_unfunded_tasks(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    campaign_path = _write_campaign(tmp_path)
    calls: list[str] = []

    def fake_run(
        self,
        task_path,
        *,
        session_id="",
        resume=False,
        limit_overrides=None,
    ):
        del self, task_path, resume, limit_overrides
        calls.append(session_id)
        return CompetitionRunResult(
            challenge_id=f"{session_id}-challenge",
            session_id=session_id,
            status="partial",
            accepted=False,
            answer="",
            exit_code=10,
            target="",
            database_path="",
            result_path="",
            report_path="",
            artifact_paths=(),
            attachment_paths=(),
            run_id=f"{session_id}-run",
            terminal_reason="budget_exhausted",
            execution_budget=_snapshot(0.10),
            budget_exhausted_fields=("max_cost_usd",),
        )

    monkeypatch.setattr(
        "netsec_runtime_v3_cli.competition_campaign.CompetitionHarness.run",
        fake_run,
    )
    monkeypatch.setattr(
        "netsec_runtime_v3_cli.competition_campaign._progress_score",
        lambda outcome: 5.0,
    )
    manager = ChallengeSessionManager(
        tmp_path / "sessions",
        max_workers=1,
        recover_on_start=False,
    )
    try:
        result = CompetitionCampaignHarness(manager).run(campaign_path)
    finally:
        manager.close()

    assert calls == ["pooled-campaign-first", "pooled-campaign-second"]
    assert result.continuations_granted == 0
    assert result.status == "completed_with_failures"
    assert all(item.status == "partial" for item in result.results)


def test_campaign_budget_policy_rejects_yaml_without_aggregate_limits(
    tmp_path: Path,
) -> None:
    campaign_path = _write_campaign(tmp_path)
    payload = yaml.safe_load(campaign_path.read_text(encoding="utf-8"))
    payload["limits"] = {}
    campaign_path.write_text(yaml.safe_dump(payload), encoding="utf-8")

    with pytest.raises(ValueError, match="requires at least one aggregate campaign limit"):
        load_competition_campaign(campaign_path)


def test_persisted_budget_state_reports_tightest_projected_limit(
    tmp_path: Path,
) -> None:
    database = tmp_path / "runtime-v3.sqlite3"
    task = TaskSpec(
        task_id="task-budget-projection",
        objective="Report the projected budget reserve stop.",
        task_type="general",
        metadata={
            "max_steps": 5,
            "execution_budget": {
                "run_limits": {
                    "max_cost_usd": 5.0,
                    "max_uncached_tokens": 10_000,
                    "max_total_tokens": 1_000,
                    "max_tool_calls": 100,
                },
                "root_instance_id": "budget-root",
                "root_role": "main_agent",
                "agent_limits_by_role": {},
            },
        },
    )
    store = RuntimeV3SQLiteStore(database)
    try:
        store.create_run("run-budget-projection", task)
        store.append_event(
            "run-budget-projection",
            RunEventType.RUN_STARTED,
            {},
        )
        store.append_event(
            "run-budget-projection",
            RunEventType.MODEL_DECISION,
            {
                "agent_instance_id": "budget-root",
                "usage": {
                    "prompt_tokens": 900,
                    "cached_prompt_tokens": 800,
                    "uncached_prompt_tokens": 100,
                    "completion_tokens": 10,
                    "estimated_cost_usd": 0.01,
                },
            },
        )
        store.append_event(
            "run-budget-projection",
            RunEventType.OBSERVATION_RECORDED,
            {
                "observation": {
                    "observation_id": "obs-budget-reserve",
                    "run_id": "run-budget-projection",
                    "step": 2,
                    "kind": "budget_exhausted",
                    "status": "blocked",
                    "source_capability": "execution_budget",
                    "payload": {"projected_budget": True},
                }
            },
        )
    finally:
        store.close()

    state = persisted_budget_state(database, "run-budget-projection")

    assert state is not None
    assert state["exhausted_fields"] == ("max_total_tokens",)
    assert state["max_steps"] == 5
