from __future__ import annotations

import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "services" / "cli"))

from agent.runtime import (  # noqa: E402
    EvidenceLedger,
    InProcessDelegationPort,
    RuntimeV3HarnessRegistry,
    default_runtime_v3_domain_agents,
    default_runtime_v3_harness_registry,
)
from netsec_runtime_v3_cli.challenge_session import (  # noqa: E402
    ChallengeSessionManager,
    SessionStatus,
)
from netsec_runtime_v3_cli.competition import (  # noqa: E402
    CompetitionHarness,
    load_competition_task,
)
from netsec_runtime_v3_cli.competition_bundle import (  # noqa: E402
    load_competition_bundle,
)
from netsec_runtime_v3_cli.headless import ProviderBundle  # noqa: E402
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionKind,
    AgentAction,
    EvaluatorFeedback,
)


class QueueModel:
    def __init__(self, actions: list[AgentAction]) -> None:
        self.actions = list(actions)
        self.contexts = []
        self.marker_reads: list[str] = []
        self.marker_path: Path | None = None

    def decide(self, context, capabilities) -> AgentAction:
        del capabilities
        if self.marker_path is not None and self.marker_path.is_file():
            self.marker_reads.append(self.marker_path.read_text(encoding="utf-8"))
        self.contexts.append(context)
        return self.actions.pop(0)


class SequenceEvaluator:
    def __init__(self, statuses: list[str]) -> None:
        self.statuses = list(statuses)
        self.calls: list[str] = []

    def submit(self, task, action, observations) -> EvaluatorFeedback:
        del task, observations
        self.calls.append(action.solution)
        status = self.statuses.pop(0)
        return EvaluatorFeedback(
            status=status,
            message=f"official evaluator returned {status} for attempt {len(self.calls)}",
            submission_id=f"official-submission-{len(self.calls)}",
            score=1.0 if status == "accepted" else 0.0,
        )


class NoTools:
    def execute(self, run_id, step, action, task):
        raise AssertionError("tool execution is not configured in this fixture")


def _write_fixture(
    tmp_path: Path,
    *,
    run_id: str,
    task_type: str = "benchmark",
    max_steps: int = 8,
    wall_time_seconds: int = 30,
    execution: dict[str, str] | None = None,
    limits_override: dict[str, int] | None = None,
) -> Path:
    attachment = tmp_path / "files" / "brief.txt"
    attachment.parent.mkdir(parents=True, exist_ok=True)
    attachment.write_text("read this challenge brief", encoding="utf-8")
    reports = tmp_path / "reports"
    reports.mkdir(parents=True, exist_ok=True)
    (reports / "competition-writeup.zh-CN.md").write_text(
        "# 解题报告\n\n完整解题过程与验证结果。\n",
        encoding="utf-8",
    )
    (reports / "competition-writeup.en-US.md").write_text(
        "# Write-up\n\nComplete solution and validation.\n",
        encoding="utf-8",
    )
    (tmp_path / "secrets.env").write_text(
        "H51_API_KEY=secret-h51-bundle-marker\n",
        encoding="utf-8",
    )
    challenge = {
        "schema_version": "netsec.runtime_v3_headless/1",
        "run_id": run_id,
        "task": {
            "adapter_id": f"adapter-{run_id}",
            "task_type": task_type,
            "objective": "Template objective replaced by the manifest prompt.",
            "target": "https://template.invalid",
            "outcome_contract": {
                "outcome_id": f"outcome-{run_id}",
                "kind": task_type,
                "evaluator_required": True,
            },
            "evaluator": {
                "evaluator_id": f"evaluator-{run_id}",
                "submission": {"url": "https://oracle.test/submit"},
                "scope_targets": ["https://oracle.test"],
            },
            "termination": {"mode": "evaluator", "partial_allowed": True},
        },
        "provider": {"type": "scripted", "actions": []},
        "secret_env": "secrets.env",
        "limits": {
            "max_steps": max_steps,
            "wall_time_seconds": wall_time_seconds,
        },
    }
    (tmp_path / "challenge.yaml").write_text(
        yaml.safe_dump(challenge, sort_keys=True),
        encoding="utf-8",
    )
    manifest: dict[str, object] = {
        "schema_version": "netsec.runtime_v3_competition_task/1",
        "challenge_id": run_id,
        "prompt": "Read the attached brief and deliver the official answer.",
        "target": "https://competition.test/challenge",
        "challenge_file": "challenge.yaml",
        "attachments": [
            "files/brief.txt",
            "reports/competition-writeup.zh-CN.md",
            "reports/competition-writeup.en-US.md",
        ],
        "extraction": {"mode": "official_evaluator"},
    }
    if execution is not None:
        manifest["execution"] = execution
    if limits_override is not None:
        manifest["limits"] = limits_override
    task_path = tmp_path / "competition.yaml"
    task_path.write_text(yaml.safe_dump(manifest, sort_keys=True), encoding="utf-8")
    return task_path


def _delegation_bundle(
    provider,
    *,
    root_model: QueueModel,
    child_models: dict[str, QueueModel],
    evaluator: SequenceEvaluator,
) -> ProviderBundle:
    domain_agents = default_runtime_v3_domain_agents()
    default_harness = default_runtime_v3_harness_registry()
    registry = RuntimeV3HarnessRegistry(
        presets=default_harness.presets,
        domain_agents=domain_agents,
    )
    ledger = EvidenceLedger()
    memory = provider.get("_memory_port")
    delegation = InProcessDelegationPort(
        model=root_model,
        tools=NoTools(),
        capabilities=(),
        domain_agents=domain_agents,
        harness_registry=registry,
        evidence_ledger=ledger,
        memory=memory,
        model_for_role=lambda role: child_models[role],
    )
    return ProviderBundle(
        model=root_model,
        tools=NoTools(),
        capabilities=(),
        evaluator=evaluator,
        evidence_ledger=ledger,
        delegation_port=delegation,
        memory=memory,
    )


def test_competition_golden_trace_delegates_roles_and_consumes_rejected_feedback(
    tmp_path: Path,
) -> None:
    task_path = _write_fixture(tmp_path, run_id="h51-golden")
    root_model = QueueModel(
        [
            AgentAction(
                kind=ActionKind.DELEGATE,
                role="cryptography_analyst",
                objective="Analyze the cryptographic clue.",
                context="Use a bounded derivation and return the concluded value.",
            ),
            AgentAction(
                kind=ActionKind.DELEGATE,
                role="reverse_engineer",
                objective="Inspect the binary clue.",
                context="Return the identified behavior relevant to the answer.",
            ),
            AgentAction(
                kind=ActionKind.SUBMIT_SOLUTION,
                solution="FLAG{candidate-one}",
            ),
            AgentAction(
                kind=ActionKind.SUBMIT_SOLUTION,
                solution="FLAG{official-accepted}",
            ),
        ]
    )
    child_models = {
        "cryptography_analyst": QueueModel(
            [
                AgentAction(
                    kind=ActionKind.OBSERVATION,
                    observation="crypto clue reduces to the first half of the answer",
                ),
                AgentAction(kind=ActionKind.FINISH, finish_reason="crypto analysis ready"),
            ]
        ),
        "reverse_engineer": QueueModel(
            [
                AgentAction(
                    kind=ActionKind.OBSERVATION,
                    observation="reverse clue confirms the second half of the answer",
                ),
                AgentAction(kind=ActionKind.FINISH, finish_reason="reverse analysis ready"),
            ]
        ),
    }
    evaluator = SequenceEvaluator(["rejected", "accepted"])

    def provider_builder(provider, *, task, secrets, mcp_tools):
        del task, secrets, mcp_tools
        return _delegation_bundle(
            provider,
            root_model=root_model,
            child_models=child_models,
            evaluator=evaluator,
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
            session_id="golden-session",
        )
        session = manager.get("golden-session")
    finally:
        manager.close()

    assert result.accepted is True
    assert result.answer == "FLAG{official-accepted}"
    assert result.status == "succeeded"
    assert result.terminal_reason == "evaluator_accepted"
    assert result.official_status == "accepted"
    assert result.evaluator_attempts == 2
    assert result.agent_instance_count == 3
    assert evaluator.calls == ["FLAG{candidate-one}", "FLAG{official-accepted}"]
    assert len(root_model.contexts) == 4
    assert root_model.contexts[0].agent_profile.preset_id == "main"
    assert root_model.contexts[0].agent_profile.role == "main_agent"
    assert root_model.contexts[0].agent_profile.target_context.value == "competition"
    assert root_model.contexts[0].agent_profile.continuity_mode.value == "single_run"
    assert root_model.contexts[0].requires_official_submission is True
    assert root_model.contexts[3].latest_evaluator_feedback is not None
    assert root_model.contexts[3].latest_evaluator_feedback.status == "rejected"
    assert "official evaluator returned rejected" in (
        root_model.contexts[3].latest_evaluator_feedback.message
    )

    bundle_path = Path(result.bundle_path)
    bundle = load_competition_bundle(bundle_path)
    assert bundle.selection.preset_id == "main"
    assert bundle.selection.role == "main_agent"
    assert bundle.selection.target_context == "competition"
    assert bundle.selection.continuity_mode == "single_run"
    assert bundle.selection.effective_profile_hash
    assert [item.status for item in bundle.evaluator_attempts] == [
        "rejected",
        "accepted",
    ]
    assert bundle.official_verdict is not None
    assert bundle.official_verdict.accepted is True
    assert bundle.official_verdict.attempt_count == 2
    roles = {item.role for item in bundle.agent_instances}
    assert roles == {
        "main_agent",
        "cryptography_analyst",
        "reverse_engineer",
    }
    assert bundle.trace.report_status == "final"
    assert bundle.projection_available is True
    bundle_text = bundle_path.read_text(encoding="utf-8")
    assert "secret-h51-bundle-marker" not in bundle_text
    assert (Path(session.isolation_root) / "state" / "memory.sqlite3").is_file()
    assert not Path(session.source_path).exists()


def test_competition_pending_session_survives_restart_and_resumes(
    tmp_path: Path,
) -> None:
    task_path = _write_fixture(tmp_path, run_id="h51-pending")
    root_model = QueueModel(
        [
            AgentAction(
                kind=ActionKind.SUBMIT_SOLUTION,
                solution="FLAG{pending-first}",
            ),
            AgentAction(
                kind=ActionKind.SUBMIT_SOLUTION,
                solution="FLAG{pending-accepted}",
            ),
        ]
    )
    evaluator = SequenceEvaluator(["pending", "accepted"])

    def provider_builder(provider, *, task, secrets, mcp_tools):
        del task, secrets, mcp_tools
        return ProviderBundle(
            model=root_model,
            tools=NoTools(),
            capabilities=(),
            evaluator=evaluator,
            evidence_ledger=EvidenceLedger(),
            memory=provider.get("_memory_port"),
        )

    root = tmp_path / "sessions"
    first_manager = ChallengeSessionManager(
        root,
        max_workers=1,
        provider_builder=provider_builder,
        recover_on_start=False,
    )
    try:
        first = CompetitionHarness(first_manager).run(
            task_path,
            session_id="pending-session",
        )
        paused_record = first_manager.get("pending-session")
    finally:
        first_manager.close()

    assert first.status == "paused"
    assert first.exit_code == 10
    assert first.accepted is False
    assert first.official_status == "pending"
    assert first.evaluator_attempts == 1
    assert paused_record.status == SessionStatus.PAUSED
    assert Path(paused_record.source_path).is_file()
    workspace = Path(paused_record.isolation_root) / "workspace"
    marker = workspace / "operator-preserved.txt"
    marker.write_text("keep-across-resume", encoding="utf-8")
    root_model.marker_path = marker
    manifest_path = tmp_path / "competition.yaml"
    manifest = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))
    manifest["prompt"] = "MUTATED prompt that must not replace the frozen Run"
    manifest["target"] = "https://mutated.invalid/challenge"
    manifest["execution"] = {
        "preset_id": "main",
        "role": "evaluated_challenge_solver",
    }
    manifest_path.write_text(yaml.safe_dump(manifest), encoding="utf-8")

    second_manager = ChallengeSessionManager(
        root,
        max_workers=1,
        provider_builder=provider_builder,
        recover_on_start=True,
    )
    try:
        assert second_manager.get("pending-session").status == SessionStatus.PAUSED
        resumed = CompetitionHarness(second_manager).run(
            task_path,
            session_id="pending-session",
            resume=True,
        )
        final_record = second_manager.get("pending-session")
    finally:
        second_manager.close()

    assert resumed.accepted is True
    assert resumed.answer == "FLAG{pending-accepted}"
    assert resumed.status == "succeeded"
    assert resumed.target == "https://competition.test/challenge"
    assert resumed.evaluator_attempts == 2
    assert len(root_model.contexts) == 2
    assert root_model.contexts[1].latest_evaluator_feedback is not None
    assert root_model.contexts[1].latest_evaluator_feedback.status == "pending"
    assert "Read the attached brief" in root_model.contexts[1].objective
    assert "MUTATED prompt" not in root_model.contexts[1].objective
    assert root_model.marker_reads == ["keep-across-resume"]
    assert final_record.status == SessionStatus.SUCCEEDED
    assert not Path(final_record.source_path).exists()
    bundle = load_competition_bundle(resumed.bundle_path)
    assert bundle.selection.role == "main_agent"
    assert [item.status for item in bundle.evaluator_attempts] == [
        "pending",
        "accepted",
    ]


def test_persisted_wall_deadline_is_not_reset_by_resume(tmp_path: Path) -> None:
    task_path = _write_fixture(
        tmp_path,
        run_id="h51-deadline",
        wall_time_seconds=30,
    )
    root_model = QueueModel(
        [
            AgentAction(
                kind=ActionKind.SUBMIT_SOLUTION,
                solution="FLAG{pending-before-deadline}",
            ),
            AgentAction(
                kind=ActionKind.SUBMIT_SOLUTION,
                solution="FLAG{must-not-run}",
            ),
        ]
    )
    evaluator = SequenceEvaluator(["pending", "accepted"])

    def provider_builder(provider, *, task, secrets, mcp_tools):
        del task, secrets, mcp_tools
        return ProviderBundle(
            model=root_model,
            tools=NoTools(),
            capabilities=(),
            evaluator=evaluator,
            evidence_ledger=EvidenceLedger(),
            memory=provider.get("_memory_port"),
        )

    root = tmp_path / "sessions"
    first_manager = ChallengeSessionManager(
        root,
        max_workers=1,
        provider_builder=provider_builder,
        recover_on_start=False,
    )
    try:
        CompetitionHarness(first_manager).run(
            task_path,
            session_id="deadline-session",
        )
    finally:
        first_manager.close()

    manifest_path = root / "deadline-session" / "session.json"
    payload = json.loads(manifest_path.read_text(encoding="utf-8"))
    payload["wall_deadline_at"] = (
        datetime.now(timezone.utc) - timedelta(seconds=1)
    ).isoformat()
    manifest_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    second_manager = ChallengeSessionManager(
        root,
        max_workers=1,
        provider_builder=provider_builder,
        recover_on_start=True,
    )
    try:
        result = CompetitionHarness(second_manager).run(
            task_path,
            session_id="deadline-session",
            resume=True,
        )
    finally:
        second_manager.close()

    assert result.status == "failed"
    assert result.exit_code == 20
    assert result.accepted is False
    assert "deadline exceeded" in result.error
    assert len(root_model.contexts) == 1
    bundle = load_competition_bundle(result.bundle_path)
    assert bundle.status == "failed"
    assert bundle.accepted is False


def test_rejected_official_verdict_cannot_be_overridden_by_model_finish(
    tmp_path: Path,
) -> None:
    task_path = _write_fixture(tmp_path, run_id="h51-rejected", max_steps=2)
    root_model = QueueModel(
        [
            AgentAction(
                kind=ActionKind.SUBMIT_SOLUTION,
                solution="FLAG{rejected-candidate}",
            ),
            AgentAction(kind=ActionKind.FINISH, finish_reason="model says done"),
        ]
    )
    evaluator = SequenceEvaluator(["rejected"])

    def provider_builder(provider, *, task, secrets, mcp_tools):
        del task, secrets, mcp_tools
        return ProviderBundle(
            model=root_model,
            tools=NoTools(),
            capabilities=(),
            evaluator=evaluator,
            evidence_ledger=EvidenceLedger(),
            memory=provider.get("_memory_port"),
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
            session_id="rejected-session",
        )
    finally:
        manager.close()

    assert result.accepted is False
    assert result.status == "partial"
    assert result.exit_code == 10
    assert result.official_status == "rejected"
    assert result.answer == ""
    assert root_model.contexts[1].latest_evaluator_feedback is not None
    assert root_model.contexts[1].latest_evaluator_feedback.status == "rejected"
    bundle = load_competition_bundle(result.bundle_path)
    assert bundle.official_verdict is not None
    assert bundle.official_verdict.status == "rejected"
    assert bundle.official_verdict.accepted is False


def test_manifest_execution_validation_and_limit_override(tmp_path: Path) -> None:
    task_path = _write_fixture(
        tmp_path,
        run_id="h51-ctf",
        task_type="ctf",
        execution={"preset_id": "ctf", "role": "ctf_solver"},
        limits_override={"max_steps": 2, "wall_time_seconds": 12},
    )
    root_model = QueueModel(
        [
            AgentAction(
                kind=ActionKind.SUBMIT_SOLUTION,
                solution="FLAG{ctf-preset}",
            )
        ]
    )
    evaluator = SequenceEvaluator(["accepted"])

    def provider_builder(provider, *, task, secrets, mcp_tools):
        del task, secrets, mcp_tools
        return ProviderBundle(
            model=root_model,
            tools=NoTools(),
            capabilities=(),
            evaluator=evaluator,
            evidence_ledger=EvidenceLedger(),
            memory=provider.get("_memory_port"),
        )

    manager = ChallengeSessionManager(
        tmp_path / "sessions",
        max_workers=1,
        provider_builder=provider_builder,
        recover_on_start=False,
    )
    try:
        result = CompetitionHarness(manager, cleanup_staging=False).run(
            task_path,
            session_id="ctf-session",
        )
        record = manager.get("ctf-session")
    finally:
        manager.close()

    assert result.accepted is True
    assert root_model.contexts[0].agent_profile.preset_id == "ctf"
    assert root_model.contexts[0].agent_profile.role == "ctf_solver"
    assert root_model.contexts[0].agent_profile.target_context.value == "competition"
    assert "ctf-solution-reasoning" in {
        item.skill_id for item in root_model.contexts[0].skills
    }
    hydrated = yaml.safe_load(Path(record.source_path).read_text(encoding="utf-8"))
    assert hydrated["limits"] == {
        "max_steps": 2,
        "wall_time_seconds": 12,
        "max_cost_usd": None,
        "max_uncached_tokens": None,
        "max_total_tokens": None,
        "max_tool_calls": None,
    }

    invalid_manifest = yaml.safe_load(task_path.read_text(encoding="utf-8"))
    invalid_manifest["execution"] = {
        "preset_id": "main",
        "role": "cryptography_analyst",
    }
    invalid_manifest["challenge_id"] = "h51-invalid-role"
    task_path.write_text(yaml.safe_dump(invalid_manifest), encoding="utf-8")
    with pytest.raises(ValueError, match="does not support task type|no Runtime V3 Role"):
        CompetitionHarness(manager).run(task_path, session_id="invalid-session")

    invalid_manifest["execution"] = {"preset_id": "missing-preset", "role": "main_agent"}
    task_path.write_text(yaml.safe_dump(invalid_manifest), encoding="utf-8")
    with pytest.raises(ValueError, match="unknown Runtime V3 execution preset"):
        CompetitionHarness(manager).run(task_path, session_id="invalid-preset")

    invalid_manifest["execution"] = {"preset_id": "main", "role": "main_agent"}
    invalid_manifest["extraction"] = {"mode": "regex", "pattern": "[unterminated"}
    task_path.write_text(yaml.safe_dump(invalid_manifest), encoding="utf-8")
    with pytest.raises(ValueError, match="invalid solution extraction regex"):
        load_competition_task(task_path)


def test_competition_cli_modules_stay_under_mechanical_boundaries() -> None:
    package = ROOT / "services" / "cli" / "netsec_runtime_v3_cli"
    limits = {
        "headless.py": 600,
        "headless_providers.py": 400,
        "challenge_process_runner.py": 200,
        "challenge_session.py": 700,
        "competition.py": 500,
        "competition_results.py": 220,
        "competition_bundle.py": 450,
    }
    for filename, limit in limits.items():
        lines = (package / filename).read_text(encoding="utf-8").splitlines()
        assert len(lines) <= limit, (
            f"{filename} regrew to {len(lines)} lines; move owned logic into a "
            "focused competition/headless module"
        )
