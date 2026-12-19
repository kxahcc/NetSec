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
    GraphHostRunExecutor,
    HostRunLaunch,
    HostRunLaunchResult,
    HostRunScheduler,
)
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


def test_scheduler_rolls_back_a_started_run_with_the_exact_start_token() -> None:
    store, engagement_id, run_id = prepared_store()
    scheduler = HostRunScheduler(
        store,
        executor=FakeExecutor(
            HostRunLaunchResult(
                status=HostRunStatus.RUNNING,
                process_id=4322,
                log_artifact_uri="runtime/host-runs/host-scheduler-1",
                message="started",
            )
        ),
    )
    started = scheduler.start_host_run(engagement_id, run_id, actor="operator")
    assert started.started_at is not None

    rolled_back = scheduler.rollback_host_run_start(
        engagement_id,
        run_id,
        expected_started_at=started.started_at,
        actor="agent_runtime",
        reason="terminal checkpoint authorization failed",
    )

    assert rolled_back.status is HostRunStatus.PREPARED
    assert rolled_back.execution_requested is False
    assert rolled_back.process_id is None
    assert rolled_back.started_at is None
    assert store.list_events(engagement_id)[-1].event_type == (
        "host_run.start_rolled_back"
    )


def test_scheduler_rollback_rejects_a_stale_start_token() -> None:
    store, engagement_id, run_id = prepared_store()
    scheduler = HostRunScheduler(
        store,
        executor=FakeExecutor(HostRunLaunchResult(status=HostRunStatus.RUNNING)),
    )
    started = scheduler.start_host_run(engagement_id, run_id, actor="operator")
    assert started.started_at is not None

    with pytest.raises(ContractViolation, match="start token"):
        scheduler.rollback_host_run_start(
            engagement_id,
            run_id,
            expected_started_at=started.started_at.replace(year=2000),
            actor="stale_worker",
        )

    assert store.get_host_run(engagement_id, run_id).status is HostRunStatus.RUNNING


def test_scheduler_compensates_when_the_started_row_commit_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    store, engagement_id, run_id = prepared_store()
    original_update = store.update_host_run
    failed_once = False

    def flaky_update(record, **kwargs):
        nonlocal failed_once
        if kwargs.get("event_type") == "host_run.started" and not failed_once:
            failed_once = True
            raise RuntimeError("synthetic run-row commit failure")
        return original_update(record, **kwargs)

    monkeypatch.setattr(store, "update_host_run", flaky_update)
    scheduler = HostRunScheduler(
        store,
        executor=FakeExecutor(HostRunLaunchResult(status=HostRunStatus.RUNNING)),
    )

    with pytest.raises(RuntimeError, match="run-row commit failure"):
        scheduler.start_host_run(engagement_id, run_id, actor="operator")

    assert store.get_host_run(engagement_id, run_id).status is HostRunStatus.PREPARED
    assert store.list_events(engagement_id)[-1].event_type == (
        "host_run.start_compensated"
    )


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
    assert not any(event.event_type.startswith("host_run.evidence_sync") for event in events)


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


def test_scheduler_does_not_own_subprocess_completion_callbacks() -> None:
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

    # Process completion and graph-node completion are owned by Agent Worker.
    # The durable scheduler intentionally exposes no V1 subprocess waiter.
    assert not hasattr(scheduler, "_wait_and_record_completion")
    assert store.get_host_run(engagement_id, run_id).status is HostRunStatus.CANCELLED


def test_scheduler_commits_graph_completion_and_is_idempotent() -> None:
    store, engagement_id, run_id = prepared_store()
    scheduler = HostRunScheduler(
        store,
        executor=FakeExecutor(HostRunLaunchResult(status=HostRunStatus.RUNNING)),
    )
    scheduler.start_host_run(engagement_id, run_id, actor="operator")

    completed = scheduler.complete_host_run(
        engagement_id,
        run_id,
        actor="agent_runtime",
        metadata={"terminal_node": "host_report_recovery"},
    )
    duplicate = scheduler.complete_host_run(engagement_id, run_id, actor="agent_runtime")

    assert completed.status is HostRunStatus.SUCCEEDED
    assert completed.completed_at is not None
    assert completed.exit_code == 0
    assert duplicate == completed
    completion_events = [event for event in store.list_events(engagement_id) if event.event_type == "host_run.completed"]
    assert len(completion_events) == 1
    assert completion_events[0].payload["terminal_node"] == "host_report_recovery"


def test_scheduler_preserves_an_exhausted_terminal_outcome() -> None:
    store, engagement_id, run_id = prepared_store()
    scheduler = HostRunScheduler(
        store,
        executor=FakeExecutor(HostRunLaunchResult(status=HostRunStatus.RUNNING)),
    )
    scheduler.start_host_run(engagement_id, run_id, actor="operator")

    completed = scheduler.complete_host_run(
        engagement_id,
        run_id,
        actor="agent_runtime",
        metadata={"terminal_node": "host_report_recovery"},
        outcome=HostRunStatus.BUDGET_EXHAUSTED,
    )

    assert completed.status is HostRunStatus.BUDGET_EXHAUSTED
    assert completed.exit_code is None
    completion = [
        event
        for event in store.list_events(engagement_id)
        if event.event_type == "host_run.completed"
    ][-1]
    assert completion.payload["completion_outcome"] == "budget_exhausted"
    with pytest.raises(ContractViolation, match="already terminal"):
        scheduler.assert_accepts_new_tasks(engagement_id, run_id)


def test_scheduler_terminal_launch_does_not_run_legacy_evidence_sync() -> None:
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
        assert not any(event.event_type.startswith("host_run.evidence_sync") for event in events)


def test_scheduler_prepares_resume_from_durable_session_checkpoint() -> None:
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

        failed = scheduler.start_host_run(engagement_id, run_id, actor="operator")
        assert failed.status is HostRunStatus.FAILED

        resumed = scheduler.prepare_resume_host_run(engagement_id, run_id, actor="operator")

        assert resumed.status is HostRunStatus.PREPARED
        assert resumed.execution_requested is False
        assert resumed.resume_checkpoint_id == latest_checkpoint["checkpoint_id"]
        assert resumed.exit_code is None
        assert "LangGraph resume prepared" in (resumed.last_message or "")
        assert store.list_events(engagement_id)[-1].event_type == "host_run.resume_prepared"


def test_scheduler_rejects_non_prepared_runs() -> None:
    store, engagement_id, run_id = prepared_store()
    current = store.get_host_run(engagement_id, run_id)
    store.update_host_run(current.model_copy(update={"status": HostRunStatus.RUNNING}), actor="operator")

    with pytest.raises(ContractViolation):
        HostRunScheduler(
            store,
            executor=FakeExecutor(HostRunLaunchResult(status=HostRunStatus.RUNNING)),
        ).start_host_run(engagement_id, run_id, actor="operator")


def test_graph_executor_activates_host_mission_runtime_directory() -> None:
    store, engagement_id, run_id = prepared_store()
    current = store.get_host_run(engagement_id, run_id)
    with workspace_temp_dir("host-scheduler-graph") as temp_dir:
        runtime_root = temp_dir / "runtime" / "host-runs"
        executor = GraphHostRunExecutor(runtime_root=runtime_root)

        launch = executor.start(current)

        assert launch.result.status is HostRunStatus.RUNNING
        assert launch.result.log_artifact_uri == str(runtime_root / run_id)
        assert "LangGraph Agent runtime" in (launch.result.message or "")
        assert (runtime_root / run_id).exists()
