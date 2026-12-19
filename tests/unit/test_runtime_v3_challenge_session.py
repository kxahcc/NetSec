from __future__ import annotations

import json
import sys
import threading
import time
from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))
sys.path.insert(0, str(ROOT / "services" / "runtime-v3-cli"))

from netsec_agent_framework.runtime_v3 import EvidenceLedger  # noqa: E402
from netsec_runtime_v3_cli.challenge_session import (  # noqa: E402
    ChallengeSessionManager,
    ChallengeSessionRecord,
    SessionRetention,
    SessionStatus,
)
from netsec_runtime_v3_cli.headless import (  # noqa: E402
    HeadlessResult,
    ProviderBundle,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionKind,
    AgentAction,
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
