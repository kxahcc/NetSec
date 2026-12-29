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

from agent.runtime import EvidenceLedger, RuntimeV3SQLiteStore  # noqa: E402
from netsec_runtime_v3_cli.cli import main as cli_main  # noqa: E402
from netsec_runtime_v3_cli.challenge_session import ChallengeSessionManager  # noqa: E402
from netsec_runtime_v3_cli.competition import (  # noqa: E402
    CompetitionLimits,
    CompetitionHarness,
    competition_result_payload,
    load_competition_task,
)
from netsec_runtime_v3_cli.headless import (  # noqa: E402
    ExecutionSelection,
    ProviderBundle,
    load_challenge,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionKind,
    AgentAction,
    ContinuityMode,
    EvaluatorFeedback,
    RunEventType,
    TargetContext,
    VerificationResult,
)


class SubmitModel:
    def __init__(self) -> None:
        self.contexts = []

    def decide(self, context, capabilities):
        del capabilities
        self.contexts.append(context)
        return AgentAction(
            kind=ActionKind.SUBMIT_SOLUTION,
            solution="FLAG{competition-fixture}",
        )


class AcceptedVerifier:
    def verify(self, task, action, observations):
        del task, action, observations
        return VerificationResult(status="accepted")


class AcceptedEvaluator:
    def submit(self, task, action, observations):
        del task, action, observations
        return EvaluatorFeedback(
            status="accepted",
            message="official competition acceptance",
            submission_id="submission-competition",
            score=1.0,
        )


class NoTools:
    def execute(self, run_id, step, action, task):
        raise AssertionError("tool execution is not configured")


def _write_competition(tmp_path: Path) -> tuple[Path, SubmitModel, Path]:
    attachment = tmp_path / "files" / "challenge.bin"
    attachment.parent.mkdir()
    attachment.write_bytes(b"competition-attachment-marker")
    reports = tmp_path / "reports"
    reports.mkdir()
    (reports / "competition-writeup.zh-CN.md").write_text(
        "# 解题报告\n\n完整解题过程与验证结果。\n",
        encoding="utf-8",
    )
    (reports / "competition-writeup.en-US.md").write_text(
        "# Write-up\n\nComplete solution and validation.\n",
        encoding="utf-8",
    )
    challenge = {
        "schema_version": "netsec.runtime_v3_headless/1",
        "run_id": "competition-challenge",
        "task": {
            "adapter_id": "competition-adapter",
            "task_type": "benchmark",
            "objective": "Template objective replaced by the competition prompt.",
            "target": "https://template.invalid",
            "outcome_contract": {
                "outcome_id": "competition-outcome",
                "kind": "benchmark",
                "evaluator_required": True,
            },
            "evaluator": {
                "evaluator_id": "competition-evaluator",
                "submission": {"url": "https://oracle.test/submit"},
                "scope_targets": ["https://oracle.test"],
            },
            "termination": {"mode": "evaluator", "partial_allowed": True},
        },
        "provider": {"type": "scripted", "actions": []},
        "limits": {"max_steps": 2, "wall_time_seconds": 30},
    }
    challenge_path = tmp_path / "challenge.yaml"
    challenge_path.write_text(yaml.safe_dump(challenge), encoding="utf-8")
    task = {
        "schema_version": "netsec.runtime_v3_competition_task/1",
        "challenge_id": "unseen-arena-2027-web-01",
        "prompt": "Read the attached artifact and submit the official answer.",
        "target": "https://competition-target.test/challenge",
        "challenge_file": "challenge.yaml",
        "attachments": [
            "files/challenge.bin",
            "reports/competition-writeup.zh-CN.md",
            "reports/competition-writeup.en-US.md",
        ],
        "extraction": {"mode": "official_evaluator"},
    }
    task_path = tmp_path / "competition.yaml"
    task_path.write_text(yaml.safe_dump(task), encoding="utf-8")
    return task_path, SubmitModel(), attachment


def test_competition_harness_reads_task_attachments_and_official_result(
    tmp_path: Path,
) -> None:
    task_path, model, attachment = _write_competition(tmp_path)

    def provider_builder(provider, *, task, secrets, mcp_tools):
        del provider, task, secrets, mcp_tools
        return ProviderBundle(
            model=model,
            tools=NoTools(),
            verifier=AcceptedVerifier(),
            evaluator=AcceptedEvaluator(),
            evidence_ledger=EvidenceLedger(),
        )

    manager = ChallengeSessionManager(
        tmp_path / "sessions",
        max_workers=1,
        provider_builder=provider_builder,
        recover_on_start=False,
    )
    try:
        result = CompetitionHarness(manager).run(
            task_path,
            session_id="competition-session",
        )
        session = manager.get("competition-session")
    finally:
        manager.close()

    assert result.accepted is True
    assert result.answer == "FLAG{competition-fixture}"
    assert result.exit_code == 0
    assert result.target == "https://competition-target.test/challenge"
    assert "files/challenge.bin" in result.attachment_paths
    assert "reports/competition-writeup.zh-CN.md" in result.attachment_paths
    assert "reports/competition-writeup.en-US.md" in result.attachment_paths
    assert Path(result.database_path).is_file()
    assert Path(result.result_path).is_file()
    assert Path(result.report_path).is_file()
    assert result.artifact_paths
    assert model.contexts[0].target == "https://competition-target.test/challenge"
    assert model.contexts[0].agent_profile is not None
    assert model.contexts[0].agent_profile.profile_id == "runtime-v3-main-agent"
    assert model.contexts[0].agent_profile.target_context.value == "competition"
    assert list(model.contexts[0].skills) == []
    assert "Read the attached artifact" in model.contexts[0].objective
    assert "files/challenge.bin" in model.contexts[0].objective
    assert Path(session.workspace_seed["files/challenge.bin"]).as_posix().endswith(
        "files/challenge.bin"
    )
    assert ".competition" in session.workspace_seed["files/challenge.bin"]
    assert not Path(session.workspace_seed["files/challenge.bin"]).exists()
    assert attachment.read_bytes() == b"competition-attachment-marker"
    payload = competition_result_payload(result)
    assert payload["schema_version"] == "netsec.runtime_v3_competition_result/1"
    assert payload["accepted"] is True


def test_competition_task_rejects_attachment_escape_and_missing_files(tmp_path: Path) -> None:
    escaped = tmp_path.parent / "outside.bin"
    escaped.write_bytes(b"outside")
    task = {
        "schema_version": "netsec.runtime_v3_competition_task/1",
        "challenge_id": "unsafe-task",
        "prompt": "Reject unsafe attachments.",
        "challenge_file": "challenge.yaml",
        "attachments": ["../outside.bin"],
    }
    task_path = tmp_path / "competition.yaml"
    task_path.write_text(yaml.safe_dump(task), encoding="utf-8")
    (tmp_path / "challenge.yaml").write_text("{}", encoding="utf-8")

    with pytest.raises(ValueError, match="stay under"):
        load_competition_task(task_path)

    task["attachments"] = ["missing.bin"]
    task_path.write_text(yaml.safe_dump(task), encoding="utf-8")
    with pytest.raises(ValueError, match="not an authorized local file"):
        load_competition_task(task_path)


def test_cli_runs_competition_task_end_to_end(tmp_path: Path, capsys) -> None:
    challenge = {
        "schema_version": "netsec.runtime_v3_headless/1",
        "run_id": "competition-cli",
        "task": {
            "adapter_id": "competition-cli-adapter",
            "task_type": "benchmark",
            "objective": "Submit the official flag.",
            "outcome_contract": {
                "outcome_id": "competition-cli-outcome",
                "kind": "benchmark",
                "evaluator_required": True,
            },
            "evaluator": {
                "evaluator_id": "competition-cli-evaluator",
                "submission": {"url": "https://oracle.test/submit"},
                "scope_targets": ["https://oracle.test"],
            },
            "termination": {"mode": "evaluator", "partial_allowed": True},
        },
        "provider": {
            "type": "scripted",
            "actions": [
                {"kind": "submit_solution", "solution": "FLAG{cli-competition}"}
            ],
            "evaluator_status": "accepted",
        },
        "limits": {"max_steps": 2, "wall_time_seconds": 30},
    }
    (tmp_path / "challenge.yaml").write_text(
        yaml.safe_dump(challenge),
        encoding="utf-8",
    )
    reports = tmp_path / "reports"
    reports.mkdir(exist_ok=True)
    (reports / "competition-writeup.zh-CN.md").write_text(
        "# 解题报告\n\n完整解题过程与验证结果。\n",
        encoding="utf-8",
    )
    (reports / "competition-writeup.en-US.md").write_text(
        "# Write-up\n\nComplete solution and validation.\n",
        encoding="utf-8",
    )
    task = {
        "schema_version": "netsec.runtime_v3_competition_task/1",
        "challenge_id": "competition-cli-task",
        "prompt": "Run the CLI competition harness.",
        "challenge_file": "challenge.yaml",
        "attachments": [
            "reports/competition-writeup.zh-CN.md",
            "reports/competition-writeup.en-US.md",
        ],
        "extraction": {"mode": "official_evaluator"},
    }
    task_path = tmp_path / "competition.yaml"
    task_path.write_text(yaml.safe_dump(task), encoding="utf-8")

    exit_code = cli_main(
        [
            "competition",
            "--task",
            str(task_path),
            "--sessions-dir",
            str(tmp_path / "sessions"),
            "--session-id",
            "cli-session",
        ]
    )
    payload = json.loads(capsys.readouterr().out)

    assert exit_code == 0
    assert payload["accepted"] is True
    assert payload["answer"] == "FLAG{cli-competition}"
    assert Path(payload["database_path"]).is_file()
    assert Path(payload["bundle_path"]).is_file()

    resumed_exit_code = cli_main(
        [
            "competition",
            "--task",
            str(task_path),
            "--sessions-dir",
            str(tmp_path / "sessions"),
            "--session-id",
            "cli-session",
            "--resume",
        ]
    )
    resumed_payload = json.loads(capsys.readouterr().out)
    assert resumed_exit_code == 0
    assert resumed_payload["accepted"] is True
    assert resumed_payload["session_id"] == "cli-session"
    assert Path(resumed_payload["bundle_path"]).is_file()


def test_regex_extraction_can_derive_flag_from_official_solution(tmp_path: Path) -> None:
    task_path, model, _attachment = _write_competition(tmp_path)
    task_payload = yaml.safe_load(task_path.read_text(encoding="utf-8"))
    task_payload["extraction"] = {
        "mode": "regex",
        "pattern": r"FLAG\{[^}]{1,100}\}",
    }
    task_path.write_text(yaml.safe_dump(task_payload), encoding="utf-8")

    def provider_builder(provider, *, task, secrets, mcp_tools):
        del provider, task, secrets, mcp_tools
        return ProviderBundle(
            model=model,
            tools=NoTools(),
            verifier=AcceptedVerifier(),
            evaluator=AcceptedEvaluator(),
            evidence_ledger=EvidenceLedger(),
        )

    manager = ChallengeSessionManager(
        tmp_path / "sessions-regex",
        max_workers=1,
        provider_builder=provider_builder,
        recover_on_start=False,
    )
    try:
        result = CompetitionHarness(manager).run(
            task_path,
            session_id="regex-session",
        )
    finally:
        manager.close()

    assert result.accepted is True
    assert result.answer == "FLAG{competition-fixture}"


def test_competition_limits_apply_headless_budget_caps(tmp_path: Path) -> None:
    task_path, _model, _attachment = _write_competition(tmp_path)
    payload = yaml.safe_load(task_path.read_text(encoding="utf-8"))
    payload["limits"] = {
        "max_steps": 77,
        "wall_time_seconds": 1200,
        "max_cost_usd": 0.12,
        "max_uncached_tokens": 1_000_000,
        "max_total_tokens": 6_000_000,
        "max_tool_calls": 256,
    }
    task_path.write_text(yaml.safe_dump(payload), encoding="utf-8")
    loaded_task = load_competition_task(task_path)
    loaded_challenge = load_challenge(loaded_task.challenge_path)

    hydrated = CompetitionHarness._hydrated_config(
        task=loaded_task,
        loaded_challenge=loaded_challenge,
        session_id="budget-session",
        execution=ExecutionSelection(
            preset_id="main",
            role="main_agent",
            target_context=TargetContext.COMPETITION,
            continuity_mode=ContinuityMode.SINGLE_RUN,
        ),
        attachment_lines=[],
    )

    assert hydrated.limits.max_steps == 77
    assert hydrated.limits.wall_time_seconds == 1200
    assert hydrated.limits.max_cost_usd == 0.12
    assert hydrated.limits.max_uncached_tokens == 1_000_000
    assert hydrated.limits.max_total_tokens == 6_000_000
    assert hydrated.limits.max_tool_calls == 256


class _BudgetedCompetitionModel:
    def __init__(self, *, submit: bool) -> None:
        self.submit = submit
        self.last_usage: dict[str, int | float] = {}

    def decide(self, context, capabilities):
        del context, capabilities
        self.last_usage = {
            "prompt_tokens": 250,
            "cached_prompt_tokens": 0,
            "uncached_prompt_tokens": 250,
            "completion_tokens": 100,
            "estimated_cost_usd": 0.02,
        }
        if self.submit:
            return AgentAction(
                kind=ActionKind.SUBMIT_SOLUTION,
                solution="FLAG{budget-continuation}",
            )
        return AgentAction(
            kind=ActionKind.OBSERVATION,
            observation="continuing until the bounded budget stops the Run",
        )


def test_competition_budget_continuation_resumes_same_run_and_finalizes_stage(
    tmp_path: Path,
) -> None:
    task_path, _model, _attachment = _write_competition(tmp_path)
    task_payload = yaml.safe_load(task_path.read_text(encoding="utf-8"))
    task_payload["limits"] = {"max_cost_usd": 0.02}
    task_path.write_text(yaml.safe_dump(task_payload), encoding="utf-8")
    challenge_path = tmp_path / "challenge.yaml"
    challenge_payload = yaml.safe_load(
        challenge_path.read_text(encoding="utf-8")
    )
    challenge_payload["limits"]["max_steps"] = 4
    challenge_path.write_text(yaml.safe_dump(challenge_payload), encoding="utf-8")
    builder_calls = 0

    def provider_builder(provider, *, task, secrets, mcp_tools):
        nonlocal builder_calls
        del provider, task, secrets, mcp_tools
        builder_calls += 1
        return ProviderBundle(
            model=_BudgetedCompetitionModel(submit=builder_calls > 1),
            tools=NoTools(),
            verifier=AcceptedVerifier(),
            evaluator=AcceptedEvaluator(),
            evidence_ledger=EvidenceLedger(),
        )

    manager = ChallengeSessionManager(
        tmp_path / "budget-sessions",
        max_workers=1,
        provider_builder=provider_builder,
        recover_on_start=False,
    )
    try:
        first = CompetitionHarness(manager).run(
            task_path,
            session_id="budget-competition",
        )
        record = manager.get("budget-competition")
        staged_source = Path(record.source_path)
        assert first.status == "partial"
        assert first.terminal_reason == "budget_exhausted"
        assert first.run_id
        assert staged_source.is_file()

        resumed = CompetitionHarness(manager).run(
            task_path,
            session_id="budget-competition",
            resume=True,
            limit_overrides=CompetitionLimits(max_cost_usd=0.05),
        )
    finally:
        manager.close()

    assert resumed.status == "succeeded"
    assert resumed.accepted is True
    assert resumed.run_id == first.run_id
    assert not staged_source.exists()
    store = RuntimeV3SQLiteStore(resumed.database_path)
    try:
        events = store.events(resumed.run_id)
        resume_event = next(
            event
            for event in reversed(events)
            if event.event_type is RunEventType.RUN_RESUMED
        )
    finally:
        store.close()
    assert resume_event.payload["budget_extension"]["previous"]["max_cost_usd"] == 0.02
    assert resume_event.payload["budget_extension"]["effective"]["max_cost_usd"] == 0.05
