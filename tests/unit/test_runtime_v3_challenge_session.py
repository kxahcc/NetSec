from __future__ import annotations

import json
import sys
import threading
import time
from datetime import datetime
from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "services" / "cli"))

from agent.runtime import EvidenceLedger, RuntimeV3SQLiteStore  # noqa: E402
from netsec_runtime_v3_cli.challenge_session import (  # noqa: E402
    ChallengeSessionManager,
    ChallengeSessionRecord,
    SessionRetention,
    SessionStatus,
)
from netsec_runtime_v3_cli.headless import (  # noqa: E402
    HeadlessRunner,
    HeadlessResult,
    ProviderBundle,
    clear_control,
    control_file,
)
from netsec_runtime_v3_cli.headless_providers import ConstantVerifier  # noqa: E402
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionKind,
    AgentAction,
    RunEventType,
    RunStatus,
    TerminationReason,
    VerificationResult,
)


def _challenge(path: Path, *, run_id: str, wall_time: int = 30, max_steps: int = 4) -> Path:
    path.write_text(
        yaml.safe_dump(
            {
                "schema_version": "netsec.runtime_v3_headless/1",
                "run_id": run_id,
                "task": {
                    "adapter_id": "session-fixture",
                    "task_type": "general",
                    "objective": "Finish the ChallengeSession fixture.",
                    "outcome_contract": {
                        "outcome_id": f"outcome-{run_id}",
                        "kind": "open_ended",
                    },
                    "termination": {"mode": "verifier", "partial_allowed": True},
                },
                "provider": {
                    "type": "scripted",
                    "actions": [{"kind": "finish", "finish_reason": "done"}],
                    "verification_status": "accepted",
                },
                "limits": {
                    "max_steps": max_steps,
                    "wall_time_seconds": wall_time,
                },
            }
        ),
        encoding="utf-8",
    )
    return path


def test_sessions_are_isolated_bounded_and_retain_results(tmp_path: Path) -> None:
    source = _challenge(tmp_path / "challenge.yaml", run_id="headless-session")
    manager = ChallengeSessionManager(
        tmp_path / "sessions",
        max_workers=2,
        recover_on_start=False,
    )
    try:
        manager.submit(source, session_id="session-a")
        manager.submit(source, session_id="session-b")
        first = manager.wait("session-a", timeout=20)
        second = manager.wait("session-b", timeout=20)
        cancelled_after_terminal = manager.cancel("session-a")
    finally:
        manager.close()

    assert first.status == SessionStatus.SUCCEEDED
    assert second.status == SessionStatus.SUCCEEDED
    assert cancelled_after_terminal.status == SessionStatus.SUCCEEDED
    first_db = Path(first.result["database_path"]).resolve()
    second_db = Path(second.result["database_path"]).resolve()
    assert first_db != second_db
    assert first_db.is_relative_to(Path(first.isolation_root))
    assert second_db.is_relative_to(Path(second.isolation_root))
    assert Path(first.result["result_path"]).is_file()
    assert Path(second.result["report_path"]).is_file()
    assert not (Path(first.isolation_root) / "workspace").exists()
    assert (Path(first.isolation_root) / "artifacts").is_dir()


class BlockingRunner:
    def run(self, challenge, *, provider_builder, cancel_event, resume=False):
        del provider_builder, resume
        cancel_event.wait(timeout=10)
        return HeadlessResult(
            run_id=challenge.config.run_id,
            status=RunStatus.CANCELLED,
            reason=TerminationReason.CANCELLED,
            exit_code=20,
            database_path=str(Path(challenge.base_dir) / "state" / "runtime.sqlite3"),
            result_path=str(Path(challenge.base_dir) / "artifacts" / "result.json"),
            report_path=str(Path(challenge.base_dir) / "artifacts" / "report.md"),
            report_status="failed",
        )


def test_queued_and_running_sessions_can_be_cancelled(tmp_path: Path) -> None:
    source = _challenge(tmp_path / "challenge.yaml", run_id="cancel-session")
    manager = ChallengeSessionManager(
        tmp_path / "sessions",
        max_workers=1,
        runner=BlockingRunner(),
        recover_on_start=False,
    )
    try:
        manager.submit(source, session_id="running")
        manager.submit(source, session_id="queued")
        deadline = time.monotonic() + 5
        while manager.get("running").status != SessionStatus.RUNNING:
            assert time.monotonic() < deadline
            time.sleep(0.01)
        queued = manager.cancel("queued")
        manager.cancel("running")
        running = manager.wait("running", timeout=5)
    finally:
        manager.close()

    assert queued.status == SessionStatus.CANCELLED
    assert running.status == SessionStatus.CANCELLED


def test_request_pause_targets_the_isolated_session_control_file(
    tmp_path: Path,
) -> None:
    source = _challenge(tmp_path / "pausable.yaml", run_id="pausable-session")

    class PauseAwareRunner:
        def run(self, challenge, *, provider_builder, cancel_event, resume=False):
            del provider_builder, resume
            marker = control_file(challenge, "pause")
            deadline = time.monotonic() + 5
            while not marker.exists() and time.monotonic() < deadline:
                if cancel_event.is_set():
                    return HeadlessResult(
                        run_id=challenge.config.run_id,
                        status=RunStatus.CANCELLED,
                        reason=TerminationReason.CANCELLED,
                        exit_code=20,
                        database_path=str(Path(challenge.base_dir) / "state" / "runtime.sqlite3"),
                        result_path=str(Path(challenge.base_dir) / "artifacts" / "result.json"),
                        report_path=str(Path(challenge.base_dir) / "artifacts" / "report.md"),
                        report_status="failed",
                    )
                time.sleep(0.01)
            assert marker.exists()
            clear_control(challenge, "pause")
            return HeadlessResult(
                run_id=challenge.config.run_id,
                status=RunStatus.PAUSED,
                reason=TerminationReason.AWAITING_USER,
                exit_code=10,
                database_path=str(Path(challenge.base_dir) / "state" / "runtime.sqlite3"),
                result_path=str(Path(challenge.base_dir) / "artifacts" / "result.json"),
                report_path=str(Path(challenge.base_dir) / "artifacts" / "report.md"),
                report_status="pending",
            )

    manager = ChallengeSessionManager(
        tmp_path / "sessions",
        max_workers=1,
        runner=PauseAwareRunner(),
        recover_on_start=False,
    )
    try:
        manager.submit(source, session_id="pausable")
        deadline = time.monotonic() + 5
        while manager.get("pausable").status != SessionStatus.RUNNING:
            assert time.monotonic() < deadline
            time.sleep(0.01)
        assert manager.request_pause("pausable") is not None
        paused = manager.wait("pausable", timeout=5)
    finally:
        manager.close()

    assert paused.status == SessionStatus.PAUSED


def test_compensated_slice_pause_preserves_active_task_wall_budget(
    tmp_path: Path,
) -> None:
    source = _challenge(
        tmp_path / "compensated.yaml",
        run_id="compensated-session",
        wall_time=30,
    )

    class PauseThenSucceedRunner:
        def __init__(self) -> None:
            self.calls = 0

        def run(self, challenge, *, provider_builder, cancel_event, resume=False):
            del provider_builder, cancel_event, resume
            self.calls += 1
            if self.calls == 1:
                marker = control_file(challenge, "pause")
                deadline = time.monotonic() + 5
                while not marker.exists() and time.monotonic() < deadline:
                    time.sleep(0.01)
                assert marker.exists()
                clear_control(challenge, "pause")
                status = RunStatus.PAUSED
                reason = TerminationReason.AWAITING_USER
                exit_code = 10
            else:
                status = RunStatus.SUCCEEDED
                reason = TerminationReason.OBJECTIVE_VERIFIED
                exit_code = 0
            return HeadlessResult(
                run_id=challenge.config.run_id,
                status=status,
                reason=reason,
                exit_code=exit_code,
                database_path=str(Path(challenge.base_dir) / "state" / "runtime.sqlite3"),
                result_path=str(Path(challenge.base_dir) / "artifacts" / "result.json"),
                report_path=str(Path(challenge.base_dir) / "artifacts" / "report.md"),
                report_status="pending" if status == RunStatus.PAUSED else "final",
            )

    manager = ChallengeSessionManager(
        tmp_path / "sessions",
        max_workers=1,
        runner=PauseThenSucceedRunner(),
        recover_on_start=False,
    )
    try:
        manager.submit(source, session_id="compensated")
        deadline = time.monotonic() + 5
        while manager.get("compensated").status != SessionStatus.RUNNING:
            assert time.monotonic() < deadline
            time.sleep(0.01)
        manager.request_pause("compensated", compensate_wall_time=True)
        paused = manager.wait("compensated", timeout=5)
        original_deadline = datetime.fromisoformat(paused.wall_deadline_at)
        assert paused.status == SessionStatus.PAUSED
        assert paused.compensate_paused_wall_time is True
        assert paused.paused_at

        time.sleep(0.15)
        manager.resume("compensated")
        completed = manager.wait("compensated", timeout=5)
    finally:
        manager.close()

    assert completed.status == SessionStatus.SUCCEEDED
    assert completed.compensate_paused_wall_time is False
    assert completed.paused_at == ""
    compensated_deadline = datetime.fromisoformat(completed.wall_deadline_at)
    assert (compensated_deadline - original_deadline).total_seconds() >= 0.1


def test_session_deadline_is_recorded_as_failed_lifecycle(tmp_path: Path) -> None:
    source = _challenge(
        tmp_path / "deadline.yaml",
        run_id="deadline-session",
        wall_time=1,
        max_steps=4,
    )

    class SleepModel:
        def decide(self, context, capabilities):
            del context, capabilities
            time.sleep(1.2)
            return AgentAction(
                kind=ActionKind.OBSERVATION,
                observation="deadline fixture still working",
            )

    class NoTools:
        def execute(self, run_id, step, action, task):
            raise AssertionError("tool execution is not configured")

    class AcceptedVerifier:
        def verify(self, task, action, observations):
            del task, action, observations
            return VerificationResult(status="accepted")

    def provider_builder(provider, *, task, secrets, mcp_tools):
        del provider, task, secrets, mcp_tools
        return ProviderBundle(
            model=SleepModel(),
            tools=NoTools(),
            verifier=AcceptedVerifier(),
            evidence_ledger=EvidenceLedger(),
        )

    manager = ChallengeSessionManager(
        tmp_path / "sessions",
        max_workers=1,
        provider_builder=provider_builder,
        recover_on_start=False,
    )
    try:
        manager.submit(source, session_id="deadline")
        record = manager.wait("deadline", timeout=10)
    finally:
        manager.close()

    assert record.status == SessionStatus.FAILED
    assert "deadline exceeded" in record.error


def test_subprocess_runner_hard_kills_a_blocked_model_provider(
    tmp_path: Path,
    monkeypatch,
) -> None:
    source = _challenge(
        tmp_path / "hard-deadline.yaml",
        run_id="hard-deadline",
        wall_time=1,
        max_steps=2,
    )
    payload = yaml.safe_load(source.read_text(encoding="utf-8"))
    payload["provider"] = {
        "type": "python_module",
        "module": "runtime_v3_blocking_provider",
        "attribute": "build_provider",
    }
    source.write_text(yaml.safe_dump(payload), encoding="utf-8")
    monkeypatch.setenv("PYTHONPATH", str(ROOT / "tests" / "fixtures"))
    manager = ChallengeSessionManager(
        tmp_path / "sessions-hard",
        max_workers=1,
        recover_on_start=False,
    )
    started = time.monotonic()
    try:
        manager.submit(source, session_id="hard-deadline")
        record = manager.wait("hard-deadline", timeout=10)
    finally:
        manager.close()

    assert time.monotonic() - started < 8
    assert record.status == SessionStatus.FAILED
    assert "deadline exceeded" in record.error


def test_running_kernel_session_observes_cooperative_cancellation(tmp_path: Path) -> None:
    source = _challenge(tmp_path / "cancel-kernel.yaml", run_id="cancel-kernel")
    entered = threading.Event()

    class SlowModel:
        def decide(self, context, capabilities):
            del context, capabilities
            entered.set()
            time.sleep(0.3)
            return AgentAction(
                kind=ActionKind.OBSERVATION,
                observation="cancellation fixture still working",
            )

    class NoTools:
        def execute(self, run_id, step, action, task):
            raise AssertionError("tool execution is not configured")

    class AcceptedVerifier:
        def verify(self, task, action, observations):
            del task, action, observations
            return VerificationResult(status="accepted")

    def provider_builder(provider, *, task, secrets, mcp_tools):
        del provider, task, secrets, mcp_tools
        return ProviderBundle(
            model=SlowModel(),
            tools=NoTools(),
            verifier=AcceptedVerifier(),
            evidence_ledger=EvidenceLedger(),
        )

    manager = ChallengeSessionManager(
        tmp_path / "sessions",
        max_workers=1,
        provider_builder=provider_builder,
        recover_on_start=False,
    )
    try:
        manager.submit(source, session_id="cancel-kernel")
        assert entered.wait(timeout=5)
        manager.cancel("cancel-kernel")
        record = manager.wait("cancel-kernel", timeout=10)
    finally:
        manager.close()

    assert record.status == SessionStatus.CANCELLED


def test_running_session_manifest_is_recovered_after_restart(tmp_path: Path) -> None:
    source = _challenge(tmp_path / "recover.yaml", run_id="recover-session")
    root = tmp_path / "sessions"
    session_dir = root / "recovered"
    session_dir.mkdir(parents=True)
    record = ChallengeSessionRecord(
        session_id="recovered",
        challenge_id="session-fixture",
        source_path=str(source),
        status=SessionStatus.RUNNING,
        isolation_root=str(session_dir),
        retention=SessionRetention(),
        created_at="2026-01-01T00:00:00+00:00",
        updated_at="2026-01-01T00:00:00+00:00",
    )
    (session_dir / "session.json").write_text(
        json.dumps(record.model_dump(mode="json"), indent=2),
        encoding="utf-8",
    )

    manager = ChallengeSessionManager(root, max_workers=1, recover_on_start=True)
    try:
        recovered = manager.wait("recovered", timeout=20)
    finally:
        manager.close()

    assert recovered.status == SessionStatus.SUCCEEDED
    assert Path(recovered.result["database_path"]).is_file()


def test_explicit_workspace_retention_keeps_isolated_workspace(tmp_path: Path) -> None:
    source = _challenge(tmp_path / "retain.yaml", run_id="retain-session")
    manager = ChallengeSessionManager(
        tmp_path / "sessions",
        max_workers=1,
        recover_on_start=False,
    )
    try:
        manager.submit(
            source,
            session_id="retained",
            retention=SessionRetention(keep_workspace_on_terminal=True),
        )
        record = manager.wait("retained", timeout=20)
    finally:
        manager.close()

    assert record.status == SessionStatus.SUCCEEDED
    assert (Path(record.isolation_root) / "workspace").is_dir()


class _BudgetedSessionModel:
    def __init__(self, *, finish: bool) -> None:
        self.finish = finish
        self.last_usage: dict[str, int | float] = {}
        self.contexts: list[object] = []

    def decide(self, context, capabilities):
        del capabilities
        self.contexts.append(context)
        self.last_usage = {
            "prompt_tokens": 300,
            "cached_prompt_tokens": 0,
            "uncached_prompt_tokens": 300,
            "completion_tokens": 100,
            "estimated_cost_usd": 0.02,
        }
        if self.finish:
            return AgentAction(kind=ActionKind.FINISH, finish_reason="done")
        return AgentAction(kind=ActionKind.OBSERVATION, observation="still working")


class _NoSessionTools:
    def execute(self, run_id, step, action, task):
        raise AssertionError("tool execution is not configured")


def test_budget_continuation_resumes_same_run_and_preserves_workspace(
    tmp_path: Path,
) -> None:
    source = _challenge(tmp_path / "budget.yaml", run_id="budget-session")
    payload = yaml.safe_load(source.read_text(encoding="utf-8"))
    payload["provider"] = {"type": "plugin"}
    payload["limits"]["max_cost_usd"] = 0.02
    source.write_text(yaml.safe_dump(payload), encoding="utf-8")
    seed = tmp_path / "seed.txt"
    seed.write_text("seed", encoding="utf-8")
    builder_calls = 0
    models: list[_BudgetedSessionModel] = []

    def provider_builder(provider, *, task, secrets, mcp_tools):
        nonlocal builder_calls
        del provider, task, secrets, mcp_tools
        builder_calls += 1
        model = _BudgetedSessionModel(finish=builder_calls > 1)
        models.append(model)
        return ProviderBundle(
            model=model,
            tools=_NoSessionTools(),
            verifier=ConstantVerifier("accepted"),
            evidence_ledger=EvidenceLedger(),
        )

    manager = ChallengeSessionManager(
        tmp_path / "sessions",
        max_workers=1,
        runner=HeadlessRunner(),
        provider_builder=provider_builder,
        recover_on_start=False,
    )
    try:
        manager.submit(
            source,
            session_id="budget-continuation",
            retention=SessionRetention(keep_workspace_on_terminal=True),
            workspace_seed={"seed.txt": seed},
        )
        first = manager.wait("budget-continuation", timeout=20)
        assert first.status == SessionStatus.PARTIAL
        assert first.result["run_reason"] == "budget_exhausted"
        workspace_marker = (
            Path(first.isolation_root) / "workspace" / "preserved.txt"
        )
        workspace_marker.write_text("preserve me", encoding="utf-8")

        manager.resume_for_budget(
            "budget-continuation",
            {"max_cost_usd": 0.05, "max_steps": 8},
        )
        resumed = manager.wait("budget-continuation", timeout=20)
    finally:
        manager.close()

    assert resumed.status == SessionStatus.SUCCEEDED
    assert resumed.result["run_id"] == first.result["run_id"]
    assert workspace_marker.read_text(encoding="utf-8") == "preserve me"
    store = RuntimeV3SQLiteStore(resumed.result["database_path"])
    try:
        events = store.events(resumed.result["run_id"])
        resume_event = next(
            event
            for event in reversed(events)
            if event.event_type is RunEventType.RUN_RESUMED
        )
        task = store.task(resumed.result["run_id"])
    finally:
        store.close()
    assert resume_event.payload["budget_extension"]["previous"]["max_cost_usd"] == 0.02
    assert resume_event.payload["budget_extension"]["effective"]["max_cost_usd"] == 0.05
    assert resume_event.payload["budget_extension"]["effective"]["max_steps"] == 8
    assert task.metadata["execution_budget"]["run_limits"]["max_cost_usd"] == 0.05
    assert task.metadata["max_steps"] == 8
    resumed_guidance = tuple(
        item
        for context in models[-1].contexts
        for item in context.workboard.capability_guidance
    )
    assert any(
        "Operator extended the Run budget" in item
        and "max_cost_usd" in item
        and "0.02 -> 0.05" in item
        for item in resumed_guidance
    )
    assert any(
        "still working" in str(entry)
        for context in models[-1].contexts
        for entry in context.history
    )


def test_budget_continuation_reads_published_runtime_database(tmp_path: Path) -> None:
    source = _challenge(tmp_path / "budget-published.yaml", run_id="budget-published")
    payload = yaml.safe_load(source.read_text(encoding="utf-8"))
    payload["provider"] = {"type": "plugin"}
    payload["scope_targets"] = ["https://benchmark.example.invalid"]
    payload["publication"] = {
        "enabled": True,
        "runtime_home": str(tmp_path / "runtime-home"),
        "project_id": "budget-published-project",
        "project_title": "Budget Published Project",
        "work_session_title": "Budget continuation",
    }
    payload["limits"]["max_cost_usd"] = 0.02
    source.write_text(yaml.safe_dump(payload), encoding="utf-8")
    attempts = 0

    def provider_builder(provider, *, task, secrets, mcp_tools):
        nonlocal attempts
        del provider, task, secrets, mcp_tools
        attempts += 1
        return ProviderBundle(
            model=_BudgetedSessionModel(finish=attempts > 1),
            tools=_NoSessionTools(),
            verifier=ConstantVerifier("accepted"),
            evidence_ledger=EvidenceLedger(),
        )

    manager = ChallengeSessionManager(
        tmp_path / "published-sessions",
        max_workers=1,
        runner=HeadlessRunner(),
        provider_builder=provider_builder,
        recover_on_start=False,
    )
    try:
        manager.submit(source, session_id="budget-published-session")
        first = manager.wait("budget-published-session", timeout=20)
        assert first.status == SessionStatus.PARTIAL
        assert first.result["run_reason"] == "budget_exhausted"
        published_database = Path(first.result["database_path"])
        assert published_database.is_file()
        assert not (
            Path(first.isolation_root) / "state" / "runtime-v3.sqlite3"
        ).exists()

        manager.resume_for_budget(
            "budget-published-session",
            {"max_cost_usd": 0.05, "max_steps": 8},
        )
        resumed = manager.wait("budget-published-session", timeout=20)
    finally:
        manager.close()

    assert resumed.status == SessionStatus.SUCCEEDED
    assert resumed.result["run_id"] == first.result["run_id"]
    assert Path(resumed.result["database_path"]) == published_database
