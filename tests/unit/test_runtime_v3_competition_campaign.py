from __future__ import annotations

import json
import sys
import threading
import time
from pathlib import Path

import pytest
import yaml


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "services" / "cli"))

from agent.runtime import EvidenceLedger  # noqa: E402
from netsec_runtime_v3_cli.challenge_session import ChallengeSessionManager  # noqa: E402
from netsec_runtime_v3_cli.cli import main as cli_main  # noqa: E402
from netsec_runtime_v3_cli.competition_campaign import (  # noqa: E402
    CompetitionCampaignHarness,
    load_competition_campaign,
)
from netsec_runtime_v3_cli.competition_scheduler import (  # noqa: E402
    CampaignSchedulerDecision,
    ModelCampaignScheduler,
)
from netsec_runtime_v3_cli.competition_results import CompetitionRunResult  # noqa: E402
from netsec_runtime_v3_cli.headless import ProviderBundle  # noqa: E402
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionKind,
    AgentAction,
    EvaluatorFeedback,
    VerificationResult,
)


class SubmitModel:
    def __init__(self, answer: str) -> None:
        self.answer = answer

    def decide(self, context, capabilities):
        del context, capabilities
        return AgentAction(kind=ActionKind.SUBMIT_SOLUTION, solution=self.answer)


class AcceptedVerifier:
    def verify(self, task, action, observations):
        del task, action, observations
        return VerificationResult(status="accepted")


class AcceptedEvaluator:
    def submit(self, task, action, observations):
        del task, action, observations
        return EvaluatorFeedback(
            status="accepted",
            message="accepted",
            submission_id="campaign-submission",
            score=1.0,
        )


class NoTools:
    def execute(self, run_id, step, action, task):
        raise AssertionError("tool execution is not configured")


def _write_task(
    campaign_root: Path,
    entry_id: str,
    *,
    adapter_id: str,
    provider_type: str = "scripted",
    fail_provider: bool = False,
    limits: dict[str, object] | None = None,
) -> Path:
    task_dir = campaign_root / entry_id
    task_dir.mkdir(parents=True, exist_ok=True)
    reports = task_dir / "reports"
    reports.mkdir(parents=True, exist_ok=True)
    (reports / "challenge-writeup.zh-CN.md").write_text(
        "# 解题报告\n\n完整解题过程与验证结果。\n",
        encoding="utf-8",
    )
    (reports / "challenge-writeup.en-US.md").write_text(
        "# Write-up\n\nComplete solution and validation.\n",
        encoding="utf-8",
    )
    challenge = {
        "schema_version": "netsec.runtime_v3_headless/1",
        "run_id": f"{entry_id}-run",
        "task": {
            "adapter_id": adapter_id,
            "task_type": "benchmark",
            "objective": "Submit the official flag.",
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
            "termination": {"mode": "evaluator", "partial_allowed": True},
        },
        "provider": {
            "type": provider_type,
            "actions": (
                [{"kind": "submit_solution", "solution": f"FLAG{{{entry_id}}}"}]
                if not fail_provider
                else []
            ),
            "verification_status": "accepted",
            "evaluator_status": "accepted",
            "test_fail": fail_provider,
        },
        "limits": {"max_steps": 4, "wall_time_seconds": 30},
    }
    (task_dir / "challenge.yaml").write_text(yaml.safe_dump(challenge), encoding="utf-8")
    task_payload: dict[str, object] = {
        "schema_version": "netsec.runtime_v3_competition_task/1",
        "challenge_id": f"{entry_id}-challenge",
        "prompt": "Read the task and submit the official answer.",
        "challenge_file": "challenge.yaml",
        "attachments": [
            "reports/challenge-writeup.zh-CN.md",
            "reports/challenge-writeup.en-US.md",
        ],
        "extraction": {"mode": "official_evaluator"},
    }
    if limits is not None:
        task_payload["limits"] = limits
    task_path = task_dir / "task.yaml"
    task_path.write_text(yaml.safe_dump(task_payload), encoding="utf-8")
    return task_path


def _write_campaign(
    tmp_path: Path,
    *,
    campaign_id: str = "campaign-test",
    total_cost: float | None = 0.24,
    default_cost: float = 0.12,
    max_parallel: int = 2,
    fail_first: bool = True,
) -> Path:
    _write_task(
        tmp_path,
        "first",
        adapter_id="first-adapter",
        provider_type="plugin",
        fail_provider=fail_first,
    )
    _write_task(
        tmp_path,
        "second",
        adapter_id="second-adapter",
        provider_type="plugin",
    )
    limits: dict[str, object] = {}
    if total_cost is not None:
        limits = {
            "max_cost_usd": total_cost,
            "max_uncached_tokens": 200_000,
            "max_total_tokens": 400_000,
            "max_tool_calls": 40,
        }
    payload = {
        "schema_version": "netsec.runtime_v3_competition_campaign/1",
        "campaign_id": campaign_id,
        "max_parallel": max_parallel,
        "wall_time_seconds": 120,
        "limits": limits,
        "default_task_limits": {
            "max_steps": 4,
            "wall_time_seconds": 30,
            "max_cost_usd": default_cost,
            "max_uncached_tokens": 100_000,
            "max_total_tokens": 200_000,
            "max_tool_calls": 20,
        },
        "tasks": [
            {"id": "first", "task": "first/task.yaml"},
            {"id": "second", "task": "second/task.yaml"},
        ],
    }
    path = tmp_path / "campaign.yaml"
    path.write_text(yaml.safe_dump(payload), encoding="utf-8")
    return path


def _provider_builder(provider, *, task, secrets, mcp_tools):
    del secrets, mcp_tools
    if provider.get("test_fail"):
        raise RuntimeError("injected provider failure")
    return ProviderBundle(
        model=SubmitModel(f"FLAG{{{task.adapter_id}}}"),
        tools=NoTools(),
        verifier=AcceptedVerifier(),
        evaluator=AcceptedEvaluator(),
        evidence_ledger=EvidenceLedger(),
    )


def test_campaign_isolates_one_failed_task_and_continues_others(tmp_path: Path) -> None:
    campaign_path = _write_campaign(tmp_path)
    manager = ChallengeSessionManager(
        tmp_path / "sessions",
        max_workers=2,
        provider_builder=_provider_builder,
        recover_on_start=False,
    )
    try:
        result = CompetitionCampaignHarness(manager).run(campaign_path)
    finally:
        manager.close()

    assert result.campaign_id == "campaign-test"
    assert result.status == "completed_with_failures"
    assert result.exit_code == 20
    assert result.task_count == 2
    assert result.succeeded_count == 1
    assert result.accepted_count == 1
    assert result.failed_count == 1
    assert [item.entry_id for item in result.results] == ["first", "second"]
    assert result.results[0].status == "failed"
    assert result.results[1].status == "succeeded"
    assert result.results[1].accepted is True
    assert result.results[0].session_id != result.results[1].session_id
    assert result.results[1].effective_limits["max_cost_usd"] == 0.12
    assert result.results[1].effective_limits["max_total_tokens"] == 200_000
    saved = json.loads(Path(result.result_path).read_text(encoding="utf-8"))
    assert saved["schema_version"] == "netsec.runtime_v3_competition_campaign_result/1"
    assert saved["result_path"] == result.result_path
    assert saved["results"][1]["accepted"] is True


def test_campaign_refills_parallel_slots_without_waiting_for_slow_task(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for entry_id in ("slow", "fast", "third"):
        _write_task(
            tmp_path,
            entry_id,
            adapter_id=f"{entry_id}-adapter",
        )
    campaign_path = tmp_path / "campaign.yaml"
    campaign_path.write_text(
        yaml.safe_dump(
            {
                "schema_version": "netsec.runtime_v3_competition_campaign/1",
                "campaign_id": "slot-refill",
                "max_parallel": 2,
                "wall_time_seconds": 30,
                "time_slice_seconds": 10,
                "pending_retry_seconds": 0.01,
                "tasks": [
                    {"id": "slow", "task": "slow/task.yaml"},
                    {"id": "fast", "task": "fast/task.yaml"},
                    {"id": "third", "task": "third/task.yaml"},
                ],
            },
            sort_keys=False,
        ),
        encoding="utf-8",
    )
    third_started = threading.Event()
    refilled_before_slow_finished: list[bool] = []

    def fake_run(
        self,
        task_path,
        *,
        session_id="",
        resume=False,
        limit_overrides=None,
    ):
        del self, task_path, resume, limit_overrides
        entry_id = session_id.rsplit("-", 1)[-1]
        if entry_id == "slow":
            refilled_before_slow_finished.append(
                third_started.wait(timeout=2.0)
            )
        elif entry_id == "third":
            third_started.set()
        return CompetitionRunResult(
            challenge_id=f"{entry_id}-challenge",
            session_id=session_id,
            status="succeeded",
            accepted=True,
            answer=f"FLAG{{{entry_id}}}",
            exit_code=0,
            target="",
            database_path="",
            result_path="",
            report_path="",
            artifact_paths=(),
            attachment_paths=(),
            run_id=f"{entry_id}-run",
            terminal_reason="evaluator_accepted",
        )

    monkeypatch.setattr(
        "netsec_runtime_v3_cli.competition_campaign.CompetitionHarness.run",
        fake_run,
    )
    manager = ChallengeSessionManager(
        tmp_path / "sessions",
        max_workers=2,
        recover_on_start=False,
    )
    try:
        result = CompetitionCampaignHarness(manager).run(campaign_path)
    finally:
        manager.close()

    assert result.accepted_count == 3
    assert refilled_before_slow_finished == [True]


def test_campaign_task_finalized_observer_cannot_change_result(
    tmp_path: Path,
) -> None:
    campaign_path = _write_campaign(tmp_path, fail_first=False, max_parallel=2)
    observed: list[str] = []

    def observe(item, outcome) -> None:
        observed.append(item.entry_id)
        assert outcome.exit_code == 0
        raise RuntimeError("observer failure must not alter campaign truth")

    manager = ChallengeSessionManager(
        tmp_path / "observer-sessions",
        max_workers=2,
        provider_builder=_provider_builder,
        recover_on_start=False,
    )
    try:
        result = CompetitionCampaignHarness(
            manager,
            task_finalized=observe,
        ).run(campaign_path)
    finally:
        manager.close()

    assert result.status == "completed"
    assert result.accepted_count == 2
    assert set(observed) == {"first", "second"}


def test_campaign_rejects_total_budget_below_sum_of_task_caps(tmp_path: Path) -> None:
    campaign_path = _write_campaign(tmp_path, total_cost=0.23)

    with pytest.raises(ValueError, match="smaller than the sum of per-task caps"):
        load_competition_campaign(campaign_path)

    accepted = load_competition_campaign(_write_campaign(tmp_path, total_cost=0.24))
    assert len(accepted.tasks) == 2
    assert all(item.effective_limits.max_cost_usd == 0.12 for item in accepted.tasks)


def test_cli_runs_competition_campaign_with_isolated_sessions(
    tmp_path: Path,
    capsys,
) -> None:
    campaign_path = _write_campaign(tmp_path, total_cost=None, max_parallel=2)
    payload = yaml.safe_load(campaign_path.read_text(encoding="utf-8"))
    payload["default_task_limits"] = {
        "max_steps": 4,
        "wall_time_seconds": 30,
    }
    payload["limits"] = {}
    for entry in payload["tasks"]:
        task_path = tmp_path / entry["task"]
        task_payload = yaml.safe_load(task_path.read_text(encoding="utf-8"))
        task_payload.pop("limits", None)
        task_path.write_text(yaml.safe_dump(task_payload), encoding="utf-8")
        challenge_path = task_path.parent / "challenge.yaml"
        challenge = yaml.safe_load(challenge_path.read_text(encoding="utf-8"))
        challenge["provider"] = {
            "type": "scripted",
            "actions": [
                {
                    "kind": "submit_solution",
                    "solution": f"FLAG{{{entry['id']}}}",
                }
            ],
            "verification_status": "accepted",
            "evaluator_status": "accepted",
        }
        challenge_path.write_text(yaml.safe_dump(challenge), encoding="utf-8")
    campaign_path.write_text(yaml.safe_dump(payload), encoding="utf-8")

    exit_code = cli_main(
        [
            "competition",
            "--campaign",
            str(campaign_path),
            "--sessions-dir",
            str(tmp_path / "cli-sessions"),
        ]
    )
    result = json.loads(capsys.readouterr().out)

    assert exit_code == 0
    assert result["status"] == "completed"
    assert result["accepted_count"] == 2
    assert result["succeeded_count"] == 2
    assert Path(result["result_path"]).is_file()


def test_campaign_resume_reuses_terminal_sessions_without_rerun(tmp_path: Path) -> None:
    campaign_path = _write_campaign(tmp_path, fail_first=False, max_parallel=2)
    sessions_root = tmp_path / "sessions"
    first_manager = ChallengeSessionManager(
        sessions_root,
        max_workers=2,
        provider_builder=_provider_builder,
        recover_on_start=False,
    )
    try:
        first = CompetitionCampaignHarness(first_manager).run(campaign_path)
    finally:
        first_manager.close()
    assert first.accepted_count == 2

    calls = 0

    def counting_builder(provider, *, task, secrets, mcp_tools):
        nonlocal calls
        calls += 1
        return _provider_builder(
            provider,
            task=task,
            secrets=secrets,
            mcp_tools=mcp_tools,
        )

    second_manager = ChallengeSessionManager(
        sessions_root,
        max_workers=2,
        provider_builder=counting_builder,
        recover_on_start=True,
    )
    try:
        resumed = CompetitionCampaignHarness(second_manager).run(
            campaign_path,
            resume=True,
        )
    finally:
        second_manager.close()

    assert resumed.status == "completed"
    assert resumed.accepted_count == 2
    assert calls == 0


def test_campaign_task_path_cannot_escape_manifest_directory(tmp_path: Path) -> None:
    campaign_path = _write_campaign(tmp_path, fail_first=False)
    payload = yaml.safe_load(campaign_path.read_text(encoding="utf-8"))
    payload["tasks"][0]["task"] = "../outside.yaml"
    campaign_path.write_text(yaml.safe_dump(payload), encoding="utf-8")

    with pytest.raises(ValueError, match="stay under the campaign directory"):
        load_competition_campaign(campaign_path)


def test_campaign_time_slices_rotate_and_resume_a_long_task(
    tmp_path: Path,
    monkeypatch,
) -> None:
    campaign_path = _write_campaign(tmp_path, fail_first=False, max_parallel=1)
    payload = yaml.safe_load(campaign_path.read_text(encoding="utf-8"))
    payload["time_slice_seconds"] = 0.05
    payload["pending_retry_seconds"] = 0.01
    payload["wall_time_seconds"] = 30
    campaign_path.write_text(yaml.safe_dump(payload), encoding="utf-8")

    calls: list[tuple[str, bool]] = []
    sessions_root = tmp_path / "slice-sessions"

    def fake_run(
        self,
        task_path,
        *,
        session_id="",
        resume=False,
        limit_overrides=None,
    ):
        del self, task_path, limit_overrides
        calls.append((session_id, bool(resume)))
        count = sum(1 for called_session, _resumed in calls if called_session == session_id)
        if session_id.endswith("-first") and count == 1:
            time.sleep(0.12)
            session_dir = sessions_root / session_id
            session_dir.mkdir(parents=True, exist_ok=True)
            (session_dir / "session.json").write_text("{}", encoding="utf-8")
            return CompetitionRunResult(
                challenge_id="first-challenge",
                session_id=session_id,
                status="paused",
                accepted=False,
                answer="",
                exit_code=10,
                target="",
                database_path="",
                result_path="",
                report_path="",
                artifact_paths=(),
                attachment_paths=(),
                run_id=session_id,
                terminal_reason="awaiting_user",
            )
        return CompetitionRunResult(
            challenge_id=f"{session_id}-challenge",
            session_id=session_id,
            status="succeeded",
            accepted=True,
            answer=f"FLAG{{{session_id}}}",
            exit_code=0,
            target="",
            database_path="",
            result_path="",
            report_path="",
            artifact_paths=(),
            attachment_paths=(),
            run_id=session_id,
            terminal_reason="evaluator_accepted",
        )

    monkeypatch.setattr(
        "netsec_runtime_v3_cli.competition_campaign.CompetitionHarness.run",
        fake_run,
    )
    manager = ChallengeSessionManager(
        sessions_root,
        max_workers=1,
        recover_on_start=False,
    )
    manager.request_pause = lambda _session_id, **_kwargs: None
    try:
        result = CompetitionCampaignHarness(manager).run(campaign_path)
    finally:
        manager.close()

    first_id = "campaign-test-first"
    second_id = "campaign-test-second"
    assert calls == [
        (first_id, False),
        (second_id, False),
        (first_id, True),
    ]
    assert result.status == "completed"
    assert result.requeued_count == 1
    assert result.accepted_count == 2
    assert [item.entry_id for item in result.results] == ["first", "second"]
    assert result.results[0].attempt_count == 2
    assert result.results[1].attempt_count == 1


def test_campaign_real_slice_pause_rotates_to_easy_task_then_resumes(
    tmp_path: Path,
) -> None:
    campaign_path = _write_campaign(
        tmp_path,
        fail_first=False,
        max_parallel=1,
    )
    payload = yaml.safe_load(campaign_path.read_text(encoding="utf-8"))
    payload["time_slice_seconds"] = 0.1
    payload["pending_retry_seconds"] = 0.01
    payload["wall_time_seconds"] = 20
    payload["limits"] = {}
    payload["default_task_limits"] = {
        "max_steps": 4,
        "wall_time_seconds": 30,
    }
    campaign_path.write_text(yaml.safe_dump(payload), encoding="utf-8")

    class SlowFirstTaskModel:
        def __init__(self) -> None:
            self.last_usage = {}

        def decide(self, context, capabilities):
            del capabilities
            if context.step >= 1:
                return AgentAction(
                    kind=ActionKind.SUBMIT_SOLUTION,
                    solution="FLAG{long-task}",
                )
            time.sleep(0.15)
            return AgentAction(
                kind=ActionKind.OBSERVATION,
                observation="long task still working",
            )

    call_order: list[str] = []

    def provider_builder(provider, *, task, secrets, mcp_tools):
        del provider, secrets, mcp_tools
        call_order.append(task.adapter_id)
        model = (
            SlowFirstTaskModel()
            if task.adapter_id == "first-adapter"
            else SubmitModel("FLAG{easy-task}")
        )
        return ProviderBundle(
            model=model,
            tools=NoTools(),
            verifier=AcceptedVerifier(),
            evaluator=AcceptedEvaluator(),
            evidence_ledger=EvidenceLedger(),
        )

    manager = ChallengeSessionManager(
        tmp_path / "real-slice-sessions",
        max_workers=1,
        provider_builder=provider_builder,
        recover_on_start=False,
    )
    try:
        result = CompetitionCampaignHarness(manager).run(campaign_path)
    finally:
        manager.close()

    first_position = call_order.index("first-adapter")
    second_position = call_order.index("second-adapter")
    assert first_position < second_position
    assert call_order[:2] == ["first-adapter", "second-adapter"]
    assert "first-adapter" in call_order[2:]
    assert result.status == "completed"
    assert result.accepted_count == 2
    assert result.requeued_count >= 1
    assert result.results[0].attempt_count >= 2
    assert result.results[0].accepted is True
    assert result.results[1].accepted is True


def test_campaign_prioritizes_agent_progress_only_after_fair_first_wave(
    tmp_path: Path,
    monkeypatch,
) -> None:
    campaign_path = _write_campaign(tmp_path, fail_first=False, max_parallel=1)
    payload = yaml.safe_load(campaign_path.read_text(encoding="utf-8"))
    payload["time_slice_seconds"] = 1
    payload["pending_retry_seconds"] = 0.01
    payload["wall_time_seconds"] = 30
    campaign_path.write_text(yaml.safe_dump(payload), encoding="utf-8")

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
        attempt = calls.count(session_id)
        if attempt == 1:
            return CompetitionRunResult(
                challenge_id=f"{session_id}-challenge",
                session_id=session_id,
                status="paused",
                accepted=False,
                answer="",
                exit_code=10,
                target="",
                database_path="",
                result_path="",
                report_path="",
                artifact_paths=(),
                attachment_paths=(),
                run_id=session_id,
                terminal_reason="evaluator_pending",
            )
        return CompetitionRunResult(
            challenge_id=f"{session_id}-challenge",
            session_id=session_id,
            status="succeeded",
            accepted=True,
            answer=f"FLAG{{{session_id}}}",
            exit_code=0,
            target="",
            database_path="",
            result_path="",
            report_path="",
            artifact_paths=(),
            attachment_paths=(),
            run_id=session_id,
            terminal_reason="evaluator_accepted",
        )

    monkeypatch.setattr(
        "netsec_runtime_v3_cli.competition_campaign.CompetitionHarness.run",
        fake_run,
    )
    monkeypatch.setattr(
        "netsec_runtime_v3_cli.competition_campaign._progress_score",
        lambda outcome: 10.0 if outcome.session_id.endswith("-second") else 0.0,
    )
    manager = ChallengeSessionManager(
        tmp_path / "progress-sessions",
        max_workers=1,
        recover_on_start=False,
    )
    try:
        result = CompetitionCampaignHarness(manager).run(campaign_path)
    finally:
        manager.close()

    assert calls == [
        "campaign-test-first",
        "campaign-test-second",
        "campaign-test-second",
        "campaign-test-first",
    ]
    assert result.status == "completed"
    assert result.accepted_count == 2
    assert result.requeued_count == 2


class _PreferSecondScheduler:
    policy = "model_directed_round_robin"

    def __init__(self) -> None:
        self.waves = 0

    def decide(
        self,
        summaries,
        *,
        default_slice_seconds,
        min_slice_seconds,
        remaining_wall_seconds,
    ):
        del summaries, min_slice_seconds, remaining_wall_seconds
        self.waves += 1
        return CampaignSchedulerDecision(
            order=("second",),
            slice_seconds=default_slice_seconds * 10,
            reason="prefer the task with stronger progress evidence",
            source="model",
        )

    def usage(self):
        return {
            "policy": self.policy,
            "scheduler_waves": self.waves,
            "model_calls": self.waves,
            "model_decisions": self.waves,
            "fallback_decisions": 0,
        }


def test_campaign_model_scheduler_orders_wave_but_cannot_skip_or_extend_slice(
    tmp_path: Path,
) -> None:
    campaign_path = _write_campaign(tmp_path, fail_first=False, max_parallel=1)
    payload = yaml.safe_load(campaign_path.read_text(encoding="utf-8"))
    payload["time_slice_seconds"] = 5
    payload["pending_retry_seconds"] = 0.01
    payload["wall_time_seconds"] = 30
    campaign_path.write_text(yaml.safe_dump(payload), encoding="utf-8")

    call_order: list[str] = []

    def provider_builder(provider, *, task, secrets, mcp_tools):
        call_order.append(task.adapter_id)
        return _provider_builder(
            provider,
            task=task,
            secrets=secrets,
            mcp_tools=mcp_tools,
        )

    scheduler = _PreferSecondScheduler()
    manager = ChallengeSessionManager(
        tmp_path / "model-scheduler-sessions",
        max_workers=1,
        provider_builder=provider_builder,
        recover_on_start=False,
    )
    try:
        result = CompetitionCampaignHarness(manager, scheduler=scheduler).run(
            campaign_path
        )
    finally:
        manager.close()

    assert call_order == ["second-adapter", "first-adapter"]
    assert result.status == "completed"
    assert result.accepted_count == 2
    assert result.scheduling_policy == "model_directed_round_robin"
    assert result.scheduler_waves == 1
    assert result.scheduler_model_decisions == 1
    assert result.scheduler_fallback_decisions == 0
    records = [
        json.loads(line)
        for line in Path(result.scheduler_decision_log).read_text(
            encoding="utf-8"
        ).splitlines()
        if line.strip()
    ]
    assert len(records) == 1
    assert records[0]["requested_order"] == ["second"]
    assert records[0]["final_order"] == ["second", "first"]
    assert records[0]["slice_seconds"] == 5.0
    assert records[0]["source"] == "model"


def _set_first_task_provider(
    campaign_path: Path,
    *,
    pricing: bool,
) -> None:
    challenge_path = campaign_path.parent / "first" / "challenge.yaml"
    challenge = yaml.safe_load(challenge_path.read_text(encoding="utf-8"))
    challenge["provider"] = {
        "type": "openai_compatible",
        "base_url": "https://model.test/v1",
        "model": "scheduler-model",
    }
    if pricing:
        challenge["provider"]["pricing"] = {
            "input_usd_per_million": 2.0,
            "output_usd_per_million": 8.0,
        }
    challenge_path.write_text(yaml.safe_dump(challenge), encoding="utf-8")


def test_campaign_scheduler_budget_is_reserved_inside_aggregate_caps(
    tmp_path: Path,
) -> None:
    campaign_path = _write_campaign(tmp_path, total_cost=0.24, fail_first=False)
    _set_first_task_provider(campaign_path, pricing=True)
    payload = yaml.safe_load(campaign_path.read_text(encoding="utf-8"))
    payload["scheduler"] = {
        "max_decisions": 2,
        "max_output_tokens": 128,
    }
    payload["limits"]["max_uncached_tokens"] = 300_000
    payload["limits"]["max_total_tokens"] = 600_000
    campaign_path.write_text(yaml.safe_dump(payload), encoding="utf-8")

    with pytest.raises(ValueError, match="must cover per-task caps .* scheduler reserve"):
        load_competition_campaign(campaign_path)

    payload["limits"]["max_cost_usd"] = 0.30
    campaign_path.write_text(yaml.safe_dump(payload), encoding="utf-8")
    loaded = load_competition_campaign(campaign_path)
    assert loaded.spec.scheduler is not None
    assert loaded.spec.scheduler.max_decisions == 2
    manager = ChallengeSessionManager(
        tmp_path / "scheduler-build",
        recover_on_start=False,
    )
    try:
        scheduler = CompetitionCampaignHarness(manager)._scheduler_for(loaded)
    finally:
        manager.close()
    assert isinstance(scheduler, ModelCampaignScheduler)
    assert scheduler.model_identity == "scheduler-model"


def test_campaign_model_scheduler_requires_priced_openai_compatible_provider(
    tmp_path: Path,
) -> None:
    campaign_path = _write_campaign(tmp_path, total_cost=None, fail_first=False)
    payload = yaml.safe_load(campaign_path.read_text(encoding="utf-8"))
    payload["scheduler"] = {"max_decisions": 2}
    campaign_path.write_text(yaml.safe_dump(payload), encoding="utf-8")
    with pytest.raises(ValueError, match="OpenAI-compatible"):
        load_competition_campaign(campaign_path)

    priced_path = _write_campaign(
        tmp_path / "priced",
        total_cost=0.24,
        fail_first=False,
    )
    _set_first_task_provider(priced_path, pricing=False)
    payload = yaml.safe_load(priced_path.read_text(encoding="utf-8"))
    payload["scheduler"] = {"max_decisions": 2}
    priced_path.write_text(yaml.safe_dump(payload), encoding="utf-8")
    with pytest.raises(ValueError, match="max_cost_usd requires provider.pricing"):
        load_competition_campaign(priced_path)


def test_campaign_requeues_transient_provider_failure_on_same_session(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    campaign_path = _write_campaign(
        tmp_path,
        campaign_id="provider-recovery",
        total_cost=0.24,
        max_parallel=1,
        fail_first=False,
    )
    payload = yaml.safe_load(campaign_path.read_text(encoding="utf-8"))
    payload["provider_recovery"] = {
        "failure_threshold": 1,
        "initial_backoff_seconds": 0.01,
        "max_backoff_seconds": 0.02,
        "backoff_multiplier": 2.0,
    }
    campaign_path.write_text(yaml.safe_dump(payload), encoding="utf-8")
    calls: list[tuple[str, bool]] = []
    failed_once: set[str] = set()

    def fake_run(
        self,
        task_path,
        *,
        session_id="",
        resume=False,
        limit_overrides=None,
    ):
        del task_path, limit_overrides
        session_dir = self.sessions.root / session_id
        session_dir.mkdir(parents=True, exist_ok=True)
        (session_dir / "session.json").write_text("{}", encoding="utf-8")
        calls.append((session_id, bool(resume)))
        entry = session_id.rsplit("-", 1)[-1]
        if entry == "first" and entry not in failed_once:
            failed_once.add(entry)
            return CompetitionRunResult(
                challenge_id="first-challenge",
                session_id=session_id,
                status="paused",
                accepted=False,
                answer="",
                exit_code=10,
                target="",
                database_path="",
                result_path="",
                report_path="",
                artifact_paths=(),
                attachment_paths=(),
                run_id="first-run",
                terminal_reason="provider_failed",
                execution_budget=None,
                provider_failure={
                    "retryable": True,
                    "status_code": 503,
                    "failure_kind": "server",
                    "provider_identity": "plugin",
                    "model_identity": "",
                },
            )
        return CompetitionRunResult(
            challenge_id=f"{entry}-challenge",
            session_id=session_id,
            status="succeeded",
            accepted=True,
            answer=f"FLAG{{{entry}}}",
            exit_code=0,
            target="",
            database_path="",
            result_path="",
            report_path="",
            artifact_paths=(),
            attachment_paths=(),
            run_id=f"{entry}-run",
            terminal_reason="evaluator_accepted",
            execution_budget=None,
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

    assert result.succeeded_count == 2
    assert result.provider_pauses == 1
    assert any(session == "provider-recovery-first" and resumed for session, resumed in calls)
    assert Path(result.provider_circuit_log).is_file()
    assert result.provider_circuits["plugin"]["status"] == "closed"


def test_campaign_fatal_provider_failure_blocks_same_provider_tasks(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    campaign_path = _write_campaign(
        tmp_path,
        campaign_id="provider-fatal",
        total_cost=0.24,
        max_parallel=1,
        fail_first=False,
    )
    calls: list[str] = []

    def fake_run(
        self,
        task_path,
        *,
        session_id="",
        resume=False,
        limit_overrides=None,
    ):
        del task_path, resume, limit_overrides
        session_dir = self.sessions.root / session_id
        session_dir.mkdir(parents=True, exist_ok=True)
        (session_dir / "session.json").write_text("{}", encoding="utf-8")
        calls.append(session_id)
        return CompetitionRunResult(
            challenge_id="first-challenge",
            session_id=session_id,
            status="failed",
            accepted=False,
            answer="",
            exit_code=20,
            target="",
            database_path="",
            result_path="",
            report_path="",
            artifact_paths=(),
            attachment_paths=(),
            run_id="first-run",
            terminal_reason="provider_failed",
            execution_budget=None,
            provider_failure={
                "retryable": False,
                "status_code": 401,
                "failure_kind": "authentication",
                "provider_identity": "plugin",
                "model_identity": "",
            },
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

    assert len(calls) == 1
    by_entry = {item.entry_id: item for item in result.results}
    assert by_entry["first"].terminal_reason == "provider_failed"
    assert by_entry["second"].status == "failed"
    assert "permanently open" in by_entry["second"].error
    assert result.provider_pauses == 0


def test_campaign_without_wall_time_bounds_continuous_provider_outage(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    campaign_path = _write_campaign(
        tmp_path,
        campaign_id="provider-outage-deadline",
        total_cost=0.24,
        max_parallel=1,
        fail_first=False,
    )
    payload = yaml.safe_load(campaign_path.read_text(encoding="utf-8"))
    payload.pop("wall_time_seconds", None)
    payload["provider_recovery"] = {
        "failure_threshold": 1,
        "initial_backoff_seconds": 0.05,
        "max_backoff_seconds": 0.05,
        "backoff_multiplier": 1.0,
        "max_retry_after_seconds": 0.05,
        "max_outage_seconds": 1.0,
    }
    campaign_path.write_text(yaml.safe_dump(payload), encoding="utf-8")
    calls: list[str] = []

    def fake_run(
        self,
        task_path,
        *,
        session_id="",
        resume=False,
        limit_overrides=None,
    ):
        del task_path, resume, limit_overrides
        session_dir = self.sessions.root / session_id
        session_dir.mkdir(parents=True, exist_ok=True)
        (session_dir / "session.json").write_text("{}", encoding="utf-8")
        calls.append(session_id)
        return CompetitionRunResult(
            challenge_id="outage-challenge",
            session_id=session_id,
            status="paused",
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
            terminal_reason="provider_failed",
            execution_budget=None,
            provider_failure={
                "retryable": True,
                "status_code": 503,
                "failure_kind": "server",
                "provider_identity": "plugin",
                "model_identity": "",
                "retry_after_seconds": 0.05,
            },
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

    assert calls
    assert all(item.status == "failed" for item in result.results)
    assert all(item.terminal_reason == "provider_failed" for item in result.results)
    assert result.provider_circuits["plugin"]["status"] == "fatal"
