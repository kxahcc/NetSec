from __future__ import annotations

import shutil
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "web-intel-agent"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "skill-service"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "knowledge-service"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))

from netsec_control_plane import EngagementCreateRequest, InMemoryControlPlaneStore  # noqa: E402
from netsec_control_plane.host_scheduler import (  # noqa: E402
    HostRunExecutionPolicy,
    HostRunLaunch,
    HostRunLaunchResult,
    HostRunScheduler,
    LocalHostRunExecutor,
)
from netsec_control_plane.agent_actions import collect_agent_action_candidates  # noqa: E402
from netsec_control_plane.host_evidence import collect_host_run_evidence_sync_records  # noqa: E402
from agent.storage.evidence import EvidenceStore  # noqa: E402
from agent.storage.session import SessionStore  # noqa: E402
from netsec_v2_contracts import (  # noqa: E402
    ContractViolation,
    HostRunRecord,
    HostRunStatus,
    PentestHandoff,
    PentestTarget,
    RunIsolation,
)


class FakeExecutor:
    def __init__(self, result: HostRunLaunchResult) -> None:
        self.result = result
        self.started: list[HostRunRecord] = []

    def start(self, record: HostRunRecord) -> HostRunLaunch:
        self.started.append(record)
        return HostRunLaunch(result=self.result)


@contextmanager
def workspace_temp_dir(prefix: str) -> Iterator[Path]:
    root = Path(__file__).resolve().parents[2] / "artifacts" / "test-temp" / f"{prefix}-{uuid4().hex}"
    root.mkdir(parents=True, exist_ok=False)
    try:
        yield root
    finally:
        shutil.rmtree(root, ignore_errors=True)


def prepared_store() -> tuple[InMemoryControlPlaneStore, str, str]:
    store = InMemoryControlPlaneStore()
    engagement = store.create_engagement(
        EngagementCreateRequest(engagement_id="eng-scheduler-1", root_domains=("example.test",))
    )
    handoff = PentestHandoff(
        handoff_id="handoff-scheduler-1",
        source_package_id="pkg-scheduler-1",
        target=PentestTarget(asset_id="asset-1", host="www.example.test"),
        approved_asset_ids=("asset-1",),
        scope_snapshot=engagement.scope_snapshot,
        run_isolation=RunIsolation(
            run_namespace="host-scheduler-1",
            evidence_namespace="evidence-scheduler-1",
            approval_queue_id="approval-scheduler-1",
        ),
    )
    record = HostRunRecord(
        run_id="host-scheduler-1",
        engagement_id=engagement.engagement_id,
        handoff=handoff,
        invocation_command=("python", "-m", "agent", "run", "--target", "www.example.test"),
    )
    store.create_host_run(record, actor="operator")
    return store, engagement.engagement_id, record.run_id


def test_scheduler_starts_prepared_run_and_records_running_state() -> None:
    store, engagement_id, run_id = prepared_store()
    executor = FakeExecutor(
        HostRunLaunchResult(
            status=HostRunStatus.RUNNING,
            process_id=4321,
            log_artifact_uri="runtime/host-runs/host-scheduler-1",
            message="started",
        )
    )

    updated = HostRunScheduler(store, executor=executor).start_host_run(engagement_id, run_id, actor="operator")

    assert updated.status is HostRunStatus.RUNNING
    assert updated.execution_requested is True
    assert updated.process_id == 4321
    assert updated.started_at is not None
    assert updated.completed_at is None
    assert executor.started[0].run_id == run_id
    assert store.list_events(engagement_id)[-1].event_type == "host_run.started"


def test_scheduler_records_immediate_executor_failure_as_terminal_event() -> None:
    store, engagement_id, run_id = prepared_store()
    executor = FakeExecutor(
        HostRunLaunchResult(
            status=HostRunStatus.FAILED,
            exit_code=127,
            log_artifact_uri="runtime/host-runs/host-scheduler-1",
            message="missing binary",
        )
    )

    updated = HostRunScheduler(store, executor=executor).start_host_run(engagement_id, run_id, actor="operator")

    assert updated.status is HostRunStatus.FAILED
    assert updated.execution_requested is True
    assert updated.exit_code == 127
    assert updated.completed_at is not None
    assert updated.last_message == "missing binary"
    events = store.list_events(engagement_id)
    assert any(event.event_type == "host_run.completed" for event in events)
    assert any(event.event_type == "host_run.evidence_sync_failed" for event in events)
    candidates = collect_agent_action_candidates(events)
    assert {candidate.action_type for candidate in candidates} == {"sync_host_evidence", "inspect_host_recovery"}
    assert all(candidate.agent_role == "host_pentest" for candidate in candidates)
    assert all(candidate.source_run_id == run_id for candidate in candidates)


def test_scheduler_cancels_prepared_run_without_process_termination() -> None:
    store, engagement_id, run_id = prepared_store()
    terminated: list[int] = []
    scheduler = HostRunScheduler(
        store,
        executor=FakeExecutor(HostRunLaunchResult(status=HostRunStatus.RUNNING, process_id=111)),
        process_terminator=lambda process_id: terminated.append(process_id) or "terminated",
    )

    updated = scheduler.cancel_host_run(
        engagement_id,
        run_id,
        actor="operator",
        reason="operator changed selected target",
    )

    events = store.list_events(engagement_id)
    cancel_event = next(event for event in events if event.event_type == "host_run.cancelled")

    assert updated.status is HostRunStatus.CANCELLED
    assert updated.completed_at is not None
    assert "operator changed selected target" in (updated.last_message or "")
    assert terminated == []
    assert cancel_event.payload["previous_status"] == "prepared"
    assert cancel_event.payload["terminate_process"] is True
    assert cancel_event.payload["process_id"] is None


def test_scheduler_cancels_running_run_and_terminates_process() -> None:
    store, engagement_id, run_id = prepared_store()
    current = store.get_host_run(engagement_id, run_id)
    store.update_host_run(
        current.model_copy(
            update={
                "status": HostRunStatus.RUNNING,
                "execution_requested": True,
                "process_id": 43210,
                "started_at": datetime.now(timezone.utc),
                "updated_at": datetime.now(timezone.utc),
            }
        ),
        actor="operator",
    )
    terminated: list[int] = []
    scheduler = HostRunScheduler(
        store,
        executor=FakeExecutor(HostRunLaunchResult(status=HostRunStatus.RUNNING)),
        process_terminator=lambda process_id: terminated.append(process_id) or f"fake SIGTERM {process_id}",
    )

    updated = scheduler.cancel_host_run(engagement_id, run_id, actor="operator", reason="stop noisy host run")

    events = store.list_events(engagement_id)
    cancel_event = next(event for event in events if event.event_type == "host_run.cancelled")

    assert updated.status is HostRunStatus.CANCELLED
    assert updated.process_id == 43210
    assert terminated == [43210]
    assert "fake SIGTERM 43210" in (updated.last_message or "")
    assert cancel_event.payload["previous_status"] == "running"
    assert cancel_event.payload["termination_message"] == "fake SIGTERM 43210"


def test_scheduler_preserves_cancelled_status_when_process_exits_after_cancel() -> None:
    store, engagement_id, run_id = prepared_store()
    current = store.get_host_run(engagement_id, run_id)
    cancelled = current.model_copy(
        update={
            "status": HostRunStatus.CANCELLED,
            "execution_requested": True,
            "process_id": 2222,
            "completed_at": datetime.now(timezone.utc),
            "updated_at": datetime.now(timezone.utc),
        }
    )
    store.update_host_run(cancelled, actor="operator")
    scheduler = HostRunScheduler(store, executor=FakeExecutor(HostRunLaunchResult(status=HostRunStatus.RUNNING)))

    class FakeProcess:
        def wait(self) -> int:
            return 143

    scheduler._wait_and_record_completion(engagement_id, run_id, FakeProcess(), actor="operator")

    updated = store.get_host_run(engagement_id, run_id)
    events = store.list_events(engagement_id)

    assert updated.status is HostRunStatus.CANCELLED
    assert updated.exit_code is None
    assert any(event.event_type == "host_run.cancelled_process_exited" for event in events)
    assert not any(
        event.event_type == "host_run.completed" and event.payload.get("exit_code") == 143 for event in events
    )


def test_scheduler_auto_syncs_host_evidence_after_run_completion() -> None:
    with workspace_temp_dir("host-scheduler-auto-sync") as temp_dir:
        run_root = temp_dir / "runtime" / "host-runs"
        evidence_store = EvidenceStore(run_root, run_id="host-scheduler-sync-1")
        run_dir = evidence_store.run_dir
        evidence_store.write_tool_artifact(
            "nmap",
            "stdout",
            "Nmap scan report for 10.0.0.5\n80/tcp open http Apache\n",
        )
        evidence_store.write_report_json({"headline": "Auto sync evidence summary"})

        session = SessionStore.open_existing(run_dir, "host-scheduler-sync-1")
        session.record_start(
            config={"llm": {"provider": "deepseek_official", "model": "deepseek-chat"}},
            intent={
                "mode": "resume",
                "planner": "llm_first",
                "target_input_type": "host",
                "selected_target": "www.example.test",
            },
            scope={
                "allowed_hosts": ["example.test"],
                "denied_hosts": [],
                "allow_subnet_targets": False,
                "max_hosts_per_run": 1,
            },
            tools=[{"tool_id": "nmap", "available": True}],
            system_prompt="NetSec V2 operator prompt",
        )
        session.write_checkpoint(
            {
                "phase": "host_pentest",
                "step_index": 4,
                "event": "checkpoint.auto_sync",
                "pending_actions": ["sync"],
                "last_control_action": "sync",
                "last_control_reason": "evidence capture",
            }
        )
        session.write_recap(
            {"kind": "structured_session_recap_v1", "headline": "Auto sync branch ready"},
            phase="host_pentest",
            step_index=4,
        )

        store, engagement_id, run_id = prepared_store()
        current = store.get_host_run(engagement_id, run_id)
        store.update_host_run(
            current.model_copy(
                update={
                    "status": HostRunStatus.RUNNING,
                    "execution_requested": True,
                    "process_id": 3333,
                    "log_artifact_uri": str(run_dir),
                    "started_at": datetime.now(timezone.utc),
                    "updated_at": datetime.now(timezone.utc),
                }
            ),
            actor="operator",
        )

        scheduler = HostRunScheduler(store, executor=FakeExecutor(HostRunLaunchResult(status=HostRunStatus.RUNNING)))

        class FakeProcess:
            def wait(self) -> int:
                return 0

        scheduler._wait_and_record_completion(engagement_id, run_id, FakeProcess(), actor="operator")

        events = store.list_events(engagement_id)
        evidence_syncs = collect_host_run_evidence_sync_records(events)
        updated = store.get_host_run(engagement_id, run_id)

        assert updated.status is HostRunStatus.SUCCEEDED
        assert updated.completed_at is not None
        assert any(event.event_type == "host_run.evidence_synced" for event in events)
        assert evidence_syncs
        assert evidence_syncs[0].run_id == run_id
        assert evidence_syncs[0].evidence_ref_count >= 2


def test_scheduler_records_failed_evidence_sync_attempts() -> None:
    with workspace_temp_dir("host-scheduler-sync-failed") as temp_dir:
        run_dir = temp_dir / "runtime" / "host-runs" / "host-scheduler-sync-failed-1"
        run_dir.mkdir(parents=True, exist_ok=True)
        store, engagement_id, run_id = prepared_store()
        scheduler = HostRunScheduler(
            store,
            executor=FakeExecutor(
                HostRunLaunchResult(
                    status=HostRunStatus.SUCCEEDED,
                    exit_code=0,
                    log_artifact_uri=str(run_dir),
                    message="completed without synced artifacts",
                )
            ),
        )

        updated = scheduler.start_host_run(engagement_id, run_id, actor="operator")
        events = store.list_events(engagement_id)

        assert updated.status is HostRunStatus.SUCCEEDED
        assert any(event.event_type == "host_run.completed" for event in events)
        assert any(event.event_type == "host_run.evidence_sync_failed" for event in events)
        failed_event = next(event for event in events if event.event_type == "host_run.evidence_sync_failed")
        assert "no host evidence artifacts found" in str(failed_event.payload["reason"])
        candidates = collect_agent_action_candidates(events)
        assert any(candidate.action_type == "sync_host_evidence" for candidate in candidates)
        assert any(candidate.risk == "local_environment" for candidate in candidates)


def test_scheduler_creates_resume_action_when_failed_run_has_checkpoint() -> None:
    with workspace_temp_dir("host-scheduler-resume-action") as temp_dir:
        run_dir = temp_dir / "runtime" / "host-runs" / "host-scheduler-resume-action-1"
        session = SessionStore(run_dir, "host-scheduler-1")
        session.record_start(
            config={"llm": {"provider": "deepseek_official", "model": "deepseek-chat"}},
            intent={
                "mode": "resume",
                "planner": "llm_first",
                "target_input_type": "host",
                "selected_target": "www.example.test",
            },
            scope={
                "allowed_hosts": ["example.test"],
                "denied_hosts": [],
                "allow_subnet_targets": False,
                "max_hosts_per_run": 1,
            },
            tools=[{"tool_id": "nmap", "available": True}],
            system_prompt="NetSec V2 operator prompt",
        )
        session.write_checkpoint(
            {
                "phase": "host_pentest",
                "step_index": 7,
                "event": "checkpoint.before_failure",
                "pending_actions": ["resume"],
                "last_control_action": "resume",
                "last_control_reason": "failed after bounded proof loop",
            }
        )
        latest_checkpoint = session.load_latest_checkpoint()
        assert latest_checkpoint is not None

        store, engagement_id, run_id = prepared_store()
        scheduler = HostRunScheduler(
            store,
            executor=FakeExecutor(
                HostRunLaunchResult(
                    status=HostRunStatus.FAILED,
                    exit_code=1,
                    log_artifact_uri=str(run_dir),
                    message="failed after checkpoint",
                )
            ),
        )

        scheduler.start_host_run(engagement_id, run_id, actor="operator")

        candidates = collect_agent_action_candidates(store.list_events(engagement_id))
        resume = next(candidate for candidate in candidates if candidate.action_type == "prepare_host_resume")

        assert resume.agent_role == "host_pentest"
        assert resume.source_run_id == run_id
        assert resume.status == "awaiting_user"
        assert resume.risk == "high_risk_gate"
        assert resume.requires_user_confirmation is True
        assert resume.retry_after_action is False
        assert resume.suggested_profile_updates["host_resume.checkpoint"] == latest_checkpoint["checkpoint_id"]


def test_scheduler_rejects_non_prepared_runs() -> None:
    store, engagement_id, run_id = prepared_store()
    current = store.get_host_run(engagement_id, run_id)
    store.update_host_run(current.model_copy(update={"status": HostRunStatus.RUNNING}), actor="operator")

    with pytest.raises(ContractViolation):
        HostRunScheduler(
            store,
            executor=FakeExecutor(HostRunLaunchResult(status=HostRunStatus.RUNNING, process_id=111)),
        ).start_host_run(engagement_id, run_id, actor="operator")


def test_local_executor_blocks_high_risk_flags_until_human_gate_allows_them() -> None:
    store, engagement_id, run_id = prepared_store()
    current = store.get_host_run(engagement_id, run_id)
    risky = current.model_copy(
        update={"invocation_command": ("python", "-m", "agent", "run", "--target", "www.example.test", "--execute")}
    )
    with workspace_temp_dir("host-scheduler-risk") as temp_dir:
        executor = LocalHostRunExecutor(
            HostRunExecutionPolicy(
                repo_root=temp_dir,
                runtime_root=temp_dir / "runtime" / "host-runs",
                allowed_binaries=("python",),
            )
        )

        launch = executor.start(risky)

        assert launch.result.status is HostRunStatus.FAILED
        assert launch.result.exit_code == 126
        assert "Human Gate" in (launch.result.message or "")
        assert (temp_dir / "runtime" / "host-runs" / run_id / "scheduler.log").exists()


def test_local_executor_injects_runtime_secret_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    store, engagement_id, run_id = prepared_store()
    captured: dict[str, dict[str, str]] = {}

    class FakePopen:
        pid = 9876

        def __init__(self, *_args, **kwargs) -> None:  # type: ignore[no-untyped-def]
            captured["env"] = kwargs["env"]

        def wait(self) -> int:
            return 0

    import netsec_control_plane.host_scheduler as host_scheduler

    monkeypatch.setattr(host_scheduler.subprocess, "Popen", FakePopen)
    current = store.get_host_run(engagement_id, run_id)
    with workspace_temp_dir("host-scheduler-env") as temp_dir:
        executor = LocalHostRunExecutor(
            HostRunExecutionPolicy(
                repo_root=temp_dir,
                runtime_root=temp_dir / "runtime" / "host-runs",
                allowed_binaries=("python",),
            ),
            env_provider=lambda: {"DEEPSEEK_API_KEY": "test-secret"},
        )

        launch = executor.start(current)

        assert launch.result.status is HostRunStatus.RUNNING
        assert launch.result.process_id == 9876
        assert captured["env"]["DEEPSEEK_API_KEY"] == "test-secret"


def test_local_executor_accepts_v1_resume_entrypoint(monkeypatch: pytest.MonkeyPatch) -> None:
    store, engagement_id, run_id = prepared_store()

    class FakePopen:
        pid = 24680

        def __init__(self, *_args, **_kwargs) -> None:  # type: ignore[no-untyped-def]
            pass

        def wait(self) -> int:
            return 0

    import netsec_control_plane.host_scheduler as host_scheduler

    monkeypatch.setattr(host_scheduler.subprocess, "Popen", FakePopen)
    current = store.get_host_run(engagement_id, run_id)
    resumed = current.model_copy(
        update={
            "invocation_command": (
                "python",
                "-m",
                "agent",
                "runs",
                "resume",
                run_id,
                "--checkpoint",
                "checkpoint-0001",
            )
        }
    )
    with workspace_temp_dir("host-scheduler-resume") as temp_dir:
        executor = LocalHostRunExecutor(
            HostRunExecutionPolicy(
                repo_root=temp_dir,
                runtime_root=temp_dir / "runtime" / "host-runs",
                allowed_binaries=("python",),
            )
        )

        launch = executor.start(resumed)

        assert launch.result.status is HostRunStatus.RUNNING
        assert launch.result.process_id == 24680
