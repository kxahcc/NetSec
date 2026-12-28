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

from agent.runtime import EvidenceLedger  # noqa: E402
from netsec_runtime_v3_cli.challenge_session import ChallengeSessionManager  # noqa: E402
from netsec_runtime_v3_cli.cli import main as cli_main  # noqa: E402
from netsec_runtime_v3_cli.competition_campaign import (  # noqa: E402
    CompetitionCampaignHarness,
    load_competition_campaign,
)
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
