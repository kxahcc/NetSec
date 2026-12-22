from __future__ import annotations

import json
import sqlite3
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[2]
for relative in (
    "",
    "packages/contracts",
    "services/control_plane",
    "services/execution",
    "services/knowledge",
    "services/skills",
    "services/web_intel",
    "services/cli",
):
    path = str(ROOT / relative) if relative else str(ROOT)
    if path not in sys.path:
        sys.path.insert(0, path)

from agent.runtime import (  # noqa: E402
    EventStoreError,
    EvidenceLedger,
    InMemoryApprovalGate,
    RuntimeV3SQLiteStore,
)
from agent.runtime.sustained_operation import (  # noqa: E402
    OperationStatus,
    RuntimeV3OperationStore,
    SustainedOperationPolicy,
    SustainedOperationSpec,
    SustainedOperationState,
)
from netsec_control_plane.runtime_v3_admission import (  # noqa: E402
    AdmissionBlockedError,
    AdmissionLimits,
    RuntimeV3AdmissionService,
)
from netsec_control_plane.runtime_v3_api_models import RuntimeV3RunRequest  # noqa: E402
from netsec_control_plane.runtime_v3_bundle import RuntimeV3ExecutionBundle  # noqa: E402
from netsec_control_plane.runtime_v3_execution import RuntimeV3RunManager  # noqa: E402
from netsec_control_plane.runtime_v3_host_resources import HostResourceSnapshot  # noqa: E402
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionKind,
    AgentAction,
    RunEventType,
    RunStatus,
    TaskSpec,
    VerificationResult,
)
from scripts.runtime_v3_retention import prune_terminal_runtime_files  # noqa: E402


def _resources() -> HostResourceSnapshot:
    return HostResourceSnapshot(
        cpu_cores=16.0,
        load_average_1m=0.2,
        memory_total_mb=32 * 1024,
        memory_available_mb=24 * 1024,
        disk_total_mb=200 * 1024,
        disk_free_mb=150 * 1024,
        source="fixture",
        available=True,
    )


def _task(
    run_id: str, *, project: str = "project-a", session: str = "session-a"
) -> TaskSpec:
    return TaskSpec(
        task_id=f"task-{run_id}",
        objective="G5.3B pressure fixture.",
        task_type="general",
        target="https://target.test",
        metadata={
            "project_id": project,
            "work_session_id": session,
            "environment_profile": "local",
        },
    )


def _add_run(
    store: RuntimeV3SQLiteStore,
    run_id: str,
    status: RunStatus,
    *,
    project: str = "project-a",
    session: str = "session-a",
) -> None:
    store.create_run(run_id, _task(run_id, project=project, session=session))
    store.set_run_status(run_id, status)


def test_admission_counts_planned_reservations_and_excludes_restoring_run(
    tmp_path: Path,
) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "admission.sqlite3")
    _add_run(store, "run-planned", RunStatus.PLANNED, project="p-a", session="s-a")
    _add_run(store, "run-running", RunStatus.RUNNING, project="p-a", session="s-b")
    _add_run(store, "run-paused", RunStatus.PAUSED, project="p-b", session="s-c")
    admission = RuntimeV3AdmissionService(
        runtime_store=store,
        limits=AdmissionLimits(
            max_active_runs_global=3,
            max_active_runs_per_project=3,
            max_active_runs_per_session=1,
        ),
        resource_probe=lambda _profile: _resources(),
    )

    snapshot = admission.snapshot(project_id="p-a", work_session_id="s-a")
    assert snapshot["active_global"] == 3
    assert snapshot["active_project"] == 2
    assert snapshot["active_session"] == 1
    with pytest.raises(AdmissionBlockedError) as blocked:
        admission.ensure_can_start(project_id="p-c", work_session_id="s-new")
    assert blocked.value.details["blocked_scope"] == "global"

    restored = admission.ensure_can_start(
        project_id="p-a",
        work_session_id="s-a",
        exclude_run_id="run-planned",
    )
    assert restored["active_global"] == 2
    assert restored["active_project"] == 1
    assert restored["active_session"] == 0


class _FinishModel:
    last_usage: dict[str, object] = {}
    last_model_invocation = True

    def decide(self, context, capabilities) -> AgentAction:
        del context, capabilities
        return AgentAction(kind=ActionKind.FINISH, finish_reason="pressure fixture")


class _AcceptedVerifier:
    last_usage: dict[str, object] = {}

    def verify(self, task, action, observations) -> VerificationResult:
        del task, action, observations
        return VerificationResult(status="accepted")


def _bundle(_task: TaskSpec, _request: RuntimeV3RunRequest) -> RuntimeV3ExecutionBundle:
    return RuntimeV3ExecutionBundle(
        model=_FinishModel(),
        tools=None,
        capabilities=(),
        verifier=_AcceptedVerifier(),
        judge=None,
        evidence_ledger=EvidenceLedger(),
        approval_gate=InMemoryApprovalGate(auto_approve=True),
    )


def _wait_until(predicate, *, timeout: float = 8.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.02)
    raise AssertionError("timed out waiting for G5.3B condition")


def test_sustained_continuation_respects_live_admission_and_reuses_reservation(
    tmp_path: Path,
) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3")
    manager = RuntimeV3RunManager(
        store=store,
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=tmp_path / "workspace",
        model_status_provider=lambda _role: {},
        secret_provider=lambda: {},
    )
    admission = RuntimeV3AdmissionService(
        runtime_store=store,
        limits=AdmissionLimits(
            max_active_runs_global=1,
            max_active_runs_per_project=0,
            max_active_runs_per_session=1,
        ),
        resource_probe=lambda _profile: _resources(),
    )
    manager.attach_admission_service(admission)
    _add_run(store, "run-other", RunStatus.PLANNED, project="other", session="other")
    request = RuntimeV3RunRequest(
        project_id="project-pressure",
        objective="Continue only when capacity is available.",
        target="https://target.test",
        task_type="general",
        scope_targets=("https://target.test",),
        capability_packs=("web-api",),
        continuity_mode="sustained",
        max_steps=4,
    )
    operation = manager.start_sustained(
        request,
        operation_id="op-admission",
        project_id="project-pressure",
        work_session_id="session-pressure",
        policy=SustainedOperationPolicy(
            max_runs=1,
            max_total_steps=8,
            max_duration_seconds=3600,
            retry_backoff_seconds=0,
            continue_after_statuses=(RunStatus.SUCCEEDED,),
        ),
        bundle_factory=_bundle,
    )
    reserved_id = "op-admission-run-001"
    assert operation.state.current_run_id == reserved_id
    assert operation.state.status is OperationStatus.WAITING
    assert operation.state.wait.reason == "run_start_failed:AdmissionBlockedError"
    with pytest.raises(Exception):
        store.run_row(reserved_id)

    store.set_run_status("run-other", RunStatus.SUCCEEDED)
    manager.tick_sustained_operations()
    _wait_until(
        lambda: store.run_row(reserved_id)["status"] == RunStatus.SUCCEEDED.value
    )
    terminal = manager.tick_sustained_operations()[0]
    assert terminal.state.status is OperationStatus.SUCCEEDED
    assert [item.run_id for item in terminal.runs] == [reserved_id]
    store.close()


def test_cancel_waiting_reserved_operation_without_runtime_row_is_truthful(
    tmp_path: Path,
) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3")
    manager = RuntimeV3RunManager(
        store=store,
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=tmp_path / "workspace",
        model_status_provider=lambda _role: {},
        secret_provider=lambda: {},
    )
    admission = RuntimeV3AdmissionService(
        runtime_store=store,
        limits=AdmissionLimits(max_active_runs_global=1),
        resource_probe=lambda _profile: _resources(),
    )
    manager.attach_admission_service(admission)
    _add_run(store, "run-capacity-holder", RunStatus.PLANNED)
    request = RuntimeV3RunRequest(
        project_id="project-cancel",
        objective="Cancel a reserved run that never acquired capacity.",
        target="https://target.test",
        task_type="general",
        scope_targets=("https://target.test",),
        capability_packs=("web-api",),
        continuity_mode="sustained",
        max_steps=4,
    )
    manager.start_sustained(
        request,
        operation_id="op-cancel-reserved",
        project_id="project-cancel",
        work_session_id="session-cancel",
        policy=SustainedOperationPolicy(
            max_runs=2,
            max_total_steps=8,
            max_duration_seconds=3600,
            retry_backoff_seconds=0,
            continue_after_statuses=(RunStatus.SUCCEEDED,),
        ),
        bundle_factory=_bundle,
    )
    reserved_id = "op-cancel-reserved-run-001"
    waiting = manager.sustained_operation("op-cancel-reserved")
    assert waiting.state.wait.reason == "run_start_failed:AdmissionBlockedError"
    cancelled = manager.cancel_sustained_operation(
        "op-cancel-reserved", reason="operator_cancel"
    )
    assert cancelled.state.status is OperationStatus.CANCELLED
    assert cancelled.runs[0].status is RunStatus.CANCELLED
    assert cancelled.state.wait.reason == "operator_cancel"
    with pytest.raises(EventStoreError):
        store.run_row(reserved_id)
    store.close()


def _operation_spec(operation_id: str) -> SustainedOperationSpec:
    return SustainedOperationSpec(
        operation_id=operation_id,
        project_id="project-a",
        work_session_id="session-a",
        objective="Keep active operations visible.",
        run_template={"objective": "bounded run"},
    )


def test_operation_store_filters_terminal_before_limit_and_migrates_status(
    tmp_path: Path,
) -> None:
    database = tmp_path / "operations.sqlite3"
    store = RuntimeV3OperationStore(database)
    active = store.create(_operation_spec("op-active"))
    terminal = store.create(_operation_spec("op-terminal"))
    lease = store.acquire_lease("op-terminal", "owner")
    store.mutate(
        "op-terminal",
        expected_version=terminal.version,
        lease=lease,
        state=terminal.state.model_copy(update={"status": OperationStatus.SUCCEEDED}),
    )
    store.release_lease(lease)

    visible = store.list_operations(limit=1)
    assert [item.spec.operation_id for item in visible] == ["op-active"]
    assert visible[0].state == active.state
    assert store.list_operations(limit=None)[0].spec.operation_id == "op-active"

    legacy_path = tmp_path / "legacy-operations.sqlite3"
    with sqlite3.connect(legacy_path) as connection:
        connection.execute(
            """
            CREATE TABLE runtime_v3_operations (
                operation_id TEXT PRIMARY KEY,
                spec_json TEXT NOT NULL,
                state_json TEXT NOT NULL,
                version INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """
        )
        for operation_id, status, timestamp in (
            ("legacy-active", OperationStatus.ACTIVE, "2026-01-01T00:00:00+00:00"),
            ("legacy-terminal", OperationStatus.SUCCEEDED, "2026-01-02T00:00:00+00:00"),
        ):
            spec = _operation_spec(operation_id)
            state = SustainedOperationState(status=status)
            connection.execute(
                "INSERT INTO runtime_v3_operations VALUES (?, ?, ?, 1, ?, ?)",
                (
                    operation_id,
                    json.dumps(spec.model_dump(mode="json"), sort_keys=True),
                    json.dumps(state.model_dump(mode="json"), sort_keys=True),
                    timestamp,
                    timestamp,
                ),
            )
    migrated = RuntimeV3OperationStore(legacy_path)
    assert [
        item.spec.operation_id for item in migrated.list_operations(limit=None)
    ] == ["legacy-active"]
    with sqlite3.connect(legacy_path) as connection:
        columns = {
            row[1]
            for row in connection.execute("PRAGMA table_info(runtime_v3_operations)")
        }
        assert "status" in columns
        statuses = dict(
            connection.execute(
                "SELECT operation_id, status FROM runtime_v3_operations"
            ).fetchall()
        )
    assert statuses == {
        "legacy-active": "active",
        "legacy-terminal": "succeeded",
    }


class _RecoveryRecordingManager(RuntimeV3RunManager):
    def __init__(self, *, store: RuntimeV3SQLiteStore, tmp_path: Path) -> None:
        super().__init__(
            store=store,
            artifact_directory=tmp_path / "artifacts",
            workspace_directory=tmp_path / "workspace",
            model_status_provider=lambda _role: {},
            secret_provider=lambda: {},
        )
        self.recovered_ids: list[str] = []

    def _request_from_stored_task(self, run_id: str):
        return run_id

    def start(self, request, *, run_id: str = "", **_kwargs) -> str:
        self.recovered_ids.append(run_id or str(request))
        return run_id


def test_recovery_finds_active_runs_beyond_five_hundred_newer_terminal_rows(
    tmp_path: Path,
) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3")
    orphan_id = "run-orphan-before-history"
    store.create_run(orphan_id, _task(orphan_id))
    store.append_event(
        orphan_id,
        RunEventType.RUN_STARTED,
        {"task_id": f"task-{orphan_id}"},
        idempotency_key="orphan-started",
    )
    for index in range(505):
        run_id = f"run-terminal-{index:03d}"
        store.create_run(run_id, _task(run_id))
        store.set_run_status(run_id, RunStatus.SUCCEEDED)

    manager = _RecoveryRecordingManager(store=store, tmp_path=tmp_path)
    assert manager.recover_running() == (orphan_id,)
    assert manager.recovered_ids == [orphan_id]
    store.close()


def test_retention_finds_old_terminal_files_beyond_five_hundred_newer_runs(
    tmp_path: Path,
) -> None:
    store_path = tmp_path / "runtime.sqlite3"
    store = RuntimeV3SQLiteStore(store_path)
    artifact_root = tmp_path / "artifacts"
    workspace_root = tmp_path / "workspace"
    old_id = "run-old-terminal"
    active_id = "run-active"
    store.create_run(old_id, _task(old_id))
    store.set_run_status(old_id, RunStatus.SUCCEEDED)
    store.create_run(active_id, _task(active_id))
    store.set_run_status(active_id, RunStatus.RUNNING)

    old_artifact = artifact_root / f"task-{old_id}"
    old_workspace = workspace_root / f"task-{old_id}"
    active_artifact = artifact_root / f"task-{active_id}"
    active_workspace = workspace_root / f"task-{active_id}"
    for directory in (old_artifact, old_workspace, active_artifact, active_workspace):
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "output.bin").write_bytes(b"pressure-retention")

    for index in range(505):
        run_id = f"run-newer-terminal-{index:03d}"
        store.create_run(run_id, _task(run_id))
        store.set_run_status(run_id, RunStatus.SUCCEEDED)

    result = prune_terminal_runtime_files(
        database_path=store_path,
        artifact_root=artifact_root,
        workspace_root=workspace_root,
        cutoff=datetime.now(timezone.utc) + timedelta(days=1),
        dry_run=False,
    )
    assert result["files"] >= 2
    assert not old_artifact.exists()
    assert not old_workspace.exists()
    assert (active_artifact / "output.bin").is_file()
    assert (active_workspace / "output.bin").is_file()
    assert store.run_row(old_id)["status"] == RunStatus.SUCCEEDED.value
    assert store.events(old_id)
    store.close()
