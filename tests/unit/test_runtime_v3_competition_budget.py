from __future__ import annotations

import json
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


def test_verified_progress_does_not_extend_unmanaged_max_steps_failure() -> None:
    pool = CampaignBudgetPool(
        policy=CompetitionBudgetPolicy(
            mode="verified_progress",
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
    pool.record_usage("second", _snapshot(0.10, total_tokens=50_000))

    assert pool.structure_allows_extension(
        "second",
        exhausted_fields=(),
    ) is False
    assert pool.structure_allows_extension(
        "second",
        exhausted_fields=("max_cost_usd",),
    ) is True
    assert pool.extension_for(
        "second",
        active_entry_ids={"second"},
        progress_gain=2.0,
        exhausted_fields=(),
    ) is None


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
    assert result.continuations_granted == 1, result.continuations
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


def test_campaign_verified_progress_renews_only_task_with_durable_progress(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    campaign_path = _write_campaign(tmp_path)
    payload = yaml.safe_load(campaign_path.read_text(encoding="utf-8"))
    payload["budget_policy"]["mode"] = "verified_progress"
    payload["budget_policy"]["min_progress_gain"] = 1.0
    campaign_path.write_text(yaml.safe_dump(payload), encoding="utf-8")
    calls: list[tuple[str, bool, float | None]] = []
    created_runs: set[str] = set()

    def _execution_budget(cost: float, total_tokens: int = 2000) -> dict:
        return _snapshot(cost, total_tokens=total_tokens)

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
        run_id = f"{entry}-run"
        database_path = session_dir / "state" / "runtime-v3.sqlite3"
        if session_id not in created_runs:
            store = RuntimeV3SQLiteStore(database_path)
            try:
                store.create_run(
                    run_id,
                    TaskSpec(
                        task_id=f"task-{entry}",
                        objective="Exercise verified progress budget scheduling.",
                        task_type="general",
                    ),
                )
                if entry == "first":
                    store.append_event(
                        run_id,
                        RunEventType.OFFICIAL_RESULT_RECORDED,
                        {
                            "finding": {
                                "finding_id": "official-finding-one",
                                "verified_result": "flag{verified}",
                            }
                        },
                        idempotency_key="official-first",
                    )
                else:
                    store.append_event(
                        run_id,
                        RunEventType.TOOL_FAILED,
                        {"summary": "bounded failure"},
                        idempotency_key="failed-second",
                    )
            finally:
                store.close()
            created_runs.add(session_id)
        if entry == "first" and attempt == 1:
            return CompetitionRunResult(
                challenge_id="first-challenge",
                session_id=session_id,
                status="partial",
                accepted=False,
                answer="",
                exit_code=10,
                target="",
                database_path=str(database_path),
                result_path="",
                report_path="",
                artifact_paths=(),
                attachment_paths=(),
                run_id=run_id,
                terminal_reason="budget_exhausted",
                execution_budget=_execution_budget(0.10),
                budget_exhausted_fields=("max_cost_usd",),
            )
        if entry == "second":
            return CompetitionRunResult(
                challenge_id="second-challenge",
                session_id=session_id,
                status="partial",
                accepted=False,
                answer="",
                exit_code=10,
                target="",
                database_path=str(database_path),
                result_path="",
                report_path="",
                artifact_paths=(),
                attachment_paths=(),
                run_id=run_id,
                terminal_reason="budget_exhausted",
                execution_budget=_execution_budget(0.05, total_tokens=50_000),
                budget_exhausted_fields=("max_cost_usd",),
            )
        return CompetitionRunResult(
            challenge_id="first-challenge",
            session_id=session_id,
            status="succeeded",
            accepted=True,
            answer="flag{verified}",
            exit_code=0,
            target="",
            database_path=str(database_path),
            result_path="",
            report_path="",
            artifact_paths=(),
            attachment_paths=(),
            run_id=run_id,
            terminal_reason="evaluator_accepted",
            execution_budget=_execution_budget(0.13),
        )

    monkeypatch.setattr(
        "netsec_runtime_v3_cli.competition_campaign.CompetitionHarness.run",
        fake_run,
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
    assert result.continuations_granted == 1
    assert len(result.continuations) == 1
    grant = result.continuations[0]
    assert grant.entry_id == "first"
    assert grant.progress_gain == 6.0
    assert grant.priority_index > 0
    assert grant.productive_posterior == pytest.approx(2.0 / 3.0, abs=1e-6)
    assert grant.normalized_cost == pytest.approx(0.5)
    assert grant.progress_signal_version == "netsec.runtime_v3_verified_progress/2"
    assert result.progress_signal_version == "netsec.runtime_v3_verified_progress/2"
    assert Path(result.progress_state_path).is_file()
    state = json.loads(Path(result.progress_state_path).read_text(encoding="utf-8"))
    assert state["entries"]["first"]["productive_slices"] == 1
    assert state["entries"]["first"]["observed_slices"] == 2
    assert result.results[0].continuation_count == 1
    assert result.results[0].verified_progress == 6.0
    assert result.results[1].continuation_count == 0
    assert "flag{verified}" not in json.dumps(state)


def test_campaign_resume_recovers_published_run_database_without_progress_state(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _write_entry(tmp_path, "only")
    campaign_path = tmp_path / "campaign.yaml"
    campaign_path.write_text(
        yaml.safe_dump(
            {
                "schema_version": "netsec.runtime_v3_competition_campaign/1",
                "campaign_id": "resume-from-result",
                "max_parallel": 1,
                "wall_time_seconds": 30,
                "time_slice_seconds": 5,
                "pending_retry_seconds": 0.01,
                "limits": {
                    "max_cost_usd": 0.20,
                    "max_total_tokens": 300_000,
                    "max_uncached_tokens": 150_000,
                    "max_tool_calls": 80,
                },
                "budget_policy": {
                    "mode": "verified_progress",
                    "max_continuations_per_task": 2,
                    "continuation_fraction": 0.5,
                    "max_task_multiplier": 2.0,
                    "min_progress_gain": 1.0,
                    "min_expected_value_per_cost": 0.25,
                },
                "tasks": [{"id": "only", "task": "only/task.yaml"}],
            }
        ),
        encoding="utf-8",
    )
    published_database = tmp_path / "runtime-home" / "state" / "runtime-v3.sqlite3"
    store = RuntimeV3SQLiteStore(published_database)
    try:
        store.create_run(
            "only-run",
            TaskSpec(
                task_id="task-only",
                objective="Recover progress from the published Run database.",
            ),
        )
        store.append_event(
            "only-run",
            RunEventType.OFFICIAL_RESULT_RECORDED,
            {
                "finding": {
                    "finding_id": "resume-finding",
                    "verified_result": "flag{resume}",
                }
            },
            idempotency_key="resume-official",
        )
    finally:
        store.close()

    session_dir = tmp_path / "sessions" / "resume-from-result-only"
    session_dir.mkdir(parents=True)
    timestamp = "2026-01-01T00:00:00+00:00"
    (session_dir / "session.json").write_text(
        json.dumps(
            {
                "schema_version": "netsec.runtime_v3_challenge_session/1",
                "session_id": "resume-from-result-only",
                "challenge_id": "only-challenge",
                "source_path": str(tmp_path / "only" / "task.yaml"),
                "status": "partial",
                "isolation_root": str(session_dir),
                "created_at": timestamp,
                "updated_at": timestamp,
                "result": {
                    "challenge_id": "only-challenge",
                    "session_id": "resume-from-result-only",
                    "run_id": "only-run",
                    "status": "partial",
                    "run_reason": "budget_exhausted",
                    "exit_code": 10,
                    "database_path": str(published_database),
                    "execution_budget": _snapshot(0.12),
                    "budget_exhausted_fields": ["max_cost_usd"],
                },
            }
        ),
        encoding="utf-8",
    )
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
        calls.append(
            (
                session_id,
                bool(resume),
                limit_overrides.max_cost_usd
                if limit_overrides is not None
                else None,
            )
        )
        return CompetitionRunResult(
            challenge_id="only-challenge",
            session_id=session_id,
            status="succeeded",
            accepted=True,
            answer="flag{resume}",
            exit_code=0,
            target="",
            database_path=str(published_database),
            result_path="",
            report_path="",
            artifact_paths=(),
            attachment_paths=(),
            run_id="only-run",
            terminal_reason="evaluator_accepted",
            execution_budget=_snapshot(0.18),
        )

    monkeypatch.setattr(
        "netsec_runtime_v3_cli.competition_campaign.CompetitionHarness.run",
        fake_run,
    )
    manager = ChallengeSessionManager(
        tmp_path / "sessions",
        max_workers=1,
        recover_on_start=False,
    )
    try:
        result = CompetitionCampaignHarness(manager).run(campaign_path, resume=True)
    finally:
        manager.close()

    assert result.succeeded_count == 1
    assert result.continuations_granted == 1
    assert calls and calls[0][0] == "resume-from-result-only"
    assert calls[0][1] is True
    assert calls[0][2] == 0.18


def test_campaign_verified_progress_prioritizes_higher_verified_gain_when_pool_is_scarce(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for entry in ("first", "second", "third"):
        _write_entry(tmp_path, entry)
    campaign_path = tmp_path / "campaign.yaml"
    campaign_path.write_text(
        yaml.safe_dump(
            {
                "schema_version": "netsec.runtime_v3_competition_campaign/1",
                "campaign_id": "priority-campaign",
                "max_parallel": 1,
                "wall_time_seconds": 30,
                "time_slice_seconds": 5,
                "pending_retry_seconds": 0.01,
                "limits": {
                    "max_cost_usd": 0.30,
                    "max_total_tokens": 450_000,
                    "max_uncached_tokens": 225_000,
                    "max_tool_calls": 120,
                },
                "budget_policy": {
                    "mode": "verified_progress",
                    "max_continuations_per_task": 1,
                    "continuation_fraction": 0.5,
                    "max_task_multiplier": 2.0,
                    "min_progress_gain": 1.0,
                },
                "tasks": [
                    {"id": "first", "task": "first/task.yaml"},
                    {"id": "second", "task": "second/task.yaml"},
                    {"id": "third", "task": "third/task.yaml"},
                ],
            }
        ),
        encoding="utf-8",
    )
    attempts: dict[str, int] = {}
    created: set[str] = set()

    def fake_run(
        self,
        task_path,
        *,
        session_id="",
        resume=False,
        limit_overrides=None,
    ):
        del task_path, resume
        entry = session_id.rsplit("-", 1)[-1]
        attempts[entry] = attempts.get(entry, 0) + 1
        session_dir = self.sessions.root / session_id
        session_dir.mkdir(parents=True, exist_ok=True)
        (session_dir / "session.json").write_text("{}", encoding="utf-8")
        run_id = f"{entry}-run"
        database_path = session_dir / "state" / "runtime-v3.sqlite3"
        if session_id not in created:
            store = RuntimeV3SQLiteStore(database_path)
            try:
                store.create_run(
                    run_id,
                    TaskSpec(
                        task_id=f"task-{entry}",
                        objective="Compare verified progress priority.",
                    ),
                )
                if entry == "first":
                    store.append_event(
                        run_id,
                        RunEventType.OFFICIAL_RESULT_RECORDED,
                        {
                            "finding": {
                                "finding_id": "priority-finding",
                                "verified_result": "flag{priority}",
                            }
                        },
                        idempotency_key="priority-official",
                    )
                elif entry == "second":
                    store.append_event(
                        run_id,
                        RunEventType.VERDICT_RECORDED,
                        {
                            "verdict": {
                                "verdict_id": "priority-verdict",
                                "status": "accepted",
                            }
                        },
                        idempotency_key="priority-verdict",
                    )
                else:
                    store.append_event(
                        run_id,
                        RunEventType.VERDICT_RECORDED,
                        {
                            "verdict": {
                                "verdict_id": "third-verdict",
                                "claim_id": "third-claim",
                                "canonical_finding_id": "third-finding",
                                "status": "accepted",
                            }
                        },
                        idempotency_key="third-verdict",
                    )
            finally:
                store.close()
            created.add(session_id)
        budget = _snapshot(
            0.04
            if entry == "third"
            else 0.16
            if entry == "first" and attempts[entry] > 1
            else 0.10,
            total_tokens=50_000 if entry == "third" else 2000,
        )
        if entry == "third" or (entry == "first" and attempts[entry] > 1):
            return CompetitionRunResult(
                challenge_id=f"{entry}-challenge",
                session_id=session_id,
                status="succeeded",
                accepted=True,
                answer=f"flag{{{entry}}}",
                exit_code=0,
                target="",
                database_path=str(database_path),
                result_path="",
                report_path="",
                artifact_paths=(),
                attachment_paths=(),
                run_id=run_id,
                terminal_reason="evaluator_accepted",
                execution_budget=budget,
            )
        return CompetitionRunResult(
            challenge_id=f"{entry}-challenge",
            session_id=session_id,
            status="partial",
            accepted=False,
            answer="",
            exit_code=10,
            target="",
            database_path=str(database_path),
            result_path="",
            report_path="",
            artifact_paths=(),
            attachment_paths=(),
            run_id=run_id,
            terminal_reason="budget_exhausted",
            execution_budget=budget,
            budget_exhausted_fields=("max_cost_usd",),
        )

    monkeypatch.setattr(
        "netsec_runtime_v3_cli.competition_campaign.CompetitionHarness.run",
        fake_run,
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

    assert result.continuations_granted == 1, result.continuations
    assert result.continuations[0].entry_id == "first"
    assert result.continuations[0].progress_gain == 6.0
    assert result.continuations[0].priority_index == pytest.approx(14.12132)
    by_entry = {item.entry_id: item for item in result.results}
    assert by_entry["first"].status == "succeeded"
    assert by_entry["first"].continuation_count == 1
    assert by_entry["second"].status == "partial"
    assert by_entry["second"].continuation_count == 0
    assert by_entry["third"].status == "succeeded"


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


def test_adaptive_continuation_uses_budget_and_multiplier_without_fixed_count_cap() -> None:
    pool = CampaignBudgetPool(
        policy=CompetitionBudgetPolicy(
            mode="verified_progress",
            adaptive_continuation=True,
            max_continuations_per_task=0,
            continuation_fraction=0.25,
            max_task_multiplier=2.0,
            min_progress_gain=1.0,
            exploration_coefficient=0.0,
        ),
        campaign_limits={
            "max_cost_usd": 1.0,
            "max_total_tokens": 2_000_000,
            "max_uncached_tokens": 1_000_000,
            "max_tool_calls": 1_000,
        },
        task_caps={
            "first": {
                "max_cost_usd": 0.20,
                "max_total_tokens": 400_000,
                "max_uncached_tokens": 200_000,
                "max_tool_calls": 200,
            },
            "second": {
                "max_cost_usd": 0.20,
                "max_total_tokens": 400_000,
                "max_uncached_tokens": 200_000,
                "max_tool_calls": 200,
            },
        },
    )
    for _ in range(4):
        extension = pool.extension_for(
            "first",
            active_entry_ids={"first", "second"},
            progress_gain=2.0,
            exhausted_fields=("max_cost_usd",),
            priority_index=4.0,
        )
        assert extension is not None
        pool.apply_extension(extension, active_entry_ids={"first", "second"})

    assert pool.continuation_counts["first"] == 4
    assert pool.allocations["first"]["max_cost_usd"] == 0.4
    assert pool.extension_for(
        "first",
        active_entry_ids={"first", "second"},
        progress_gain=2.0,
        exhausted_fields=("max_cost_usd",),
        priority_index=4.0,
    ) is None


def test_adaptive_continuation_accepts_bounded_model_weight() -> None:
    pool = CampaignBudgetPool(
        policy=CompetitionBudgetPolicy(
            mode="verified_progress",
            adaptive_continuation=True,
            max_continuations_per_task=0,
            continuation_fraction=0.25,
            max_task_multiplier=2.0,
            min_progress_gain=1.0,
        ),
        campaign_limits={"max_cost_usd": 1.0},
        task_caps={"first": {"max_cost_usd": 0.20}},
    )
    extension = pool.extension_for(
        "first",
        active_entry_ids={"first"},
        progress_gain=2.0,
        exhausted_fields=("max_cost_usd",),
        priority_index=4.0,
        extension_weight=1.5,
    )

    assert extension is not None
    assert extension["extension_weight"] == 1.5
    assert extension["granted"]["max_cost_usd"] == 0.05


def test_director_weight_never_enlarges_a_budget_grant() -> None:
    pool = CampaignBudgetPool(
        policy=CompetitionBudgetPolicy(
            mode="verified_progress",
            adaptive_continuation=True,
            max_continuations_per_task=0,
            continuation_fraction=0.25,
            max_task_multiplier=2.0,
            min_progress_gain=1.0,
        ),
        campaign_limits={"max_cost_usd": 1.0},
        task_caps={"first": {"max_cost_usd": 0.20}},
    )
    low = pool.extension_for(
        "first",
        active_entry_ids={"first"},
        progress_gain=6.0,
        exhausted_fields=("max_cost_usd",),
        priority_index=4.0,
        extension_weight=0.5,
    )
    high = pool.extension_for(
        "first",
        active_entry_ids={"first"},
        progress_gain=6.0,
        exhausted_fields=("max_cost_usd",),
        priority_index=4.0,
        extension_weight=1.5,
    )
    assert low is not None and high is not None
    assert low["granted"] == high["granted"] == {"max_cost_usd": 0.05}


def test_forty_task_pool_anchors_continuation_to_fair_share_not_declared_ceiling() -> None:
    task_ids = [f"task-{index:02d}" for index in range(40)]
    pool = CampaignBudgetPool(
        policy=CompetitionBudgetPolicy(
            mode="verified_progress",
            adaptive_continuation=True,
            max_continuations_per_task=0,
            continuation_fraction=0.35,
            max_task_multiplier=4.0,
            min_progress_gain=1.0,
            min_expected_value_per_cost=0.25,
        ),
        campaign_limits={"max_cost_usd": 5.0},
        task_caps={entry_id: {"max_cost_usd": 0.75} for entry_id in task_ids},
    )
    assert pool.initial_allocations["task-00"]["max_cost_usd"] == 0.125

    for _ in range(20):
        extension = pool.extension_for(
            "task-00",
            active_entry_ids={"task-00"},
            progress_gain=6.0,
            exhausted_fields=("max_cost_usd",),
            priority_index=4.0,
        )
        if extension is None:
            break
        assert extension["granted"]["max_cost_usd"] <= 0.04375
        pool.apply_extension(extension, active_entry_ids={"task-00"})

    assert pool.allocations["task-00"]["max_cost_usd"] <= 0.5
    assert pool.allocations["task-00"]["max_cost_usd"] < 0.75


def test_verified_progress_requires_positive_expected_value_per_cost() -> None:
    pool = CampaignBudgetPool(
        policy=CompetitionBudgetPolicy(
            mode="verified_progress",
            max_continuations_per_task=2,
            continuation_fraction=0.5,
            max_task_multiplier=2.0,
            min_progress_gain=1.0,
            min_expected_value_per_cost=0.25,
        ),
        campaign_limits={"max_cost_usd": 0.20},
        task_caps={
            "first": {"max_cost_usd": 0.12},
            "second": {"max_cost_usd": 0.12},
        },
    )
    assert pool.extension_for(
        "second",
        active_entry_ids={"second"},
        progress_gain=6.0,
        exhausted_fields=("max_cost_usd",),
        priority_index=0.10,
    ) is None
    assert pool.extension_for(
        "second",
        active_entry_ids={"second"},
        progress_gain=6.0,
        exhausted_fields=("max_cost_usd",),
        priority_index=0.50,
    ) is not None
