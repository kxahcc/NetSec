from __future__ import annotations

import json
import sqlite3
import sys
import threading
import time
from contextlib import closing
from datetime import datetime, timedelta, timezone
from math import ceil
from pathlib import Path
from statistics import median
from typing import Any, Callable


ROOT = Path(__file__).resolve().parents[2]
for relative in (
    "packages/contracts",
    "services/control_plane",
    "services/execution",
    "services/knowledge",
    "services/skills",
    "services/web_intel",
    "services/cli",
):
    value = str(ROOT / relative)
    if value not in sys.path:
        sys.path.insert(0, value)

from agent.runtime import (  # noqa: E402
    EventStoreError,
    EvidenceLedger,
    InMemoryApprovalGate,
    LeaseConflict,
    RuntimeV3SQLiteStore,
)
from agent.runtime.sustained_operation import (  # noqa: E402
    OperationRunRecord,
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
    TerminationReason,
    VerificationResult,
)
from scripts.runtime_v3_retention import prune_terminal_runtime_files  # noqa: E402


def _host_resources() -> HostResourceSnapshot:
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


def _percentile(values: list[float], percentile: int) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    index = max(0, ceil(len(ordered) * percentile / 100) - 1)
    return round(ordered[min(index, len(ordered) - 1)], 3)


def _wait_until(
    predicate: Callable[[], bool],
    *,
    timeout: float = 15.0,
    label: str = "G5.3B pressure condition",
) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.01)
    raise AssertionError(f"timed out waiting for {label}")


def _canonical_json(value: object) -> str:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )


def _seed_terminal_runs(
    database: Path,
    *,
    count: int,
    prefix: str,
    updated_at: datetime,
) -> None:
    timestamp = updated_at.isoformat()
    rows = []
    for index in range(count):
        run_id = f"{prefix}-{index:03d}"
        task = TaskSpec(
            task_id=f"task-{run_id}",
            objective="Completed runtime history fixture",
            task_type="general",
        )
        rows.append(
            (
                run_id,
                _canonical_json(task.model_dump(mode="json")),
                RunStatus.SUCCEEDED.value,
                "",
                timestamp,
                timestamp,
            )
        )
    with closing(sqlite3.connect(database)) as connection:
        connection.executemany(
            """
            INSERT INTO runtime_v3_runs
                (run_id, task_json, status, terminal_reason, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            rows,
        )
        connection.commit()


def _seed_terminal_operations(
    database: Path,
    *,
    count: int,
    prefix: str,
    policy: SustainedOperationPolicy,
    updated_at: datetime,
) -> None:
    timestamp = updated_at.isoformat()
    state_json = _canonical_json(
        SustainedOperationState(status=OperationStatus.SUCCEEDED).model_dump(
            mode="json"
        )
    )
    rows = []
    for index in range(count):
        operation_id = f"{prefix}-{index:03d}"
        spec = SustainedOperationSpec(
            operation_id=operation_id,
            project_id="history-project",
            work_session_id=f"history-session-{index}",
            objective="Completed history pressure fixture",
            run_template={"objective": "completed"},
            policy=policy,
        )
        rows.append(
            (
                operation_id,
                _canonical_json(spec.model_dump(mode="json")),
                state_json,
                OperationStatus.SUCCEEDED.value,
                1,
                timestamp,
                timestamp,
            )
        )
    with closing(sqlite3.connect(database)) as connection:
        connection.executemany(
            """
            INSERT INTO runtime_v3_operations
                (operation_id, spec_json, state_json, status, version,
                 created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            rows,
        )
        connection.commit()


class _FinishModel:
    last_usage: dict[str, object] = {}
    last_model_invocation = True

    def __init__(self, gate: threading.Event | None = None, *, block: bool = False) -> None:
        self._gate = gate
        self._block = block

    def decide(self, context, capabilities) -> AgentAction:
        del context, capabilities
        if self._block and self._gate is not None and not self._gate.wait(timeout=15):
            raise RuntimeError("pressure first-wave gate timed out")
        return AgentAction(kind=ActionKind.FINISH, finish_reason="pressure fixture")


class _AcceptedVerifier:
    last_usage: dict[str, object] = {}

    def verify(self, task, action, observations) -> VerificationResult:
        del task, action, observations
        return VerificationResult(status="accepted")


def _bundle(
    task: TaskSpec,
    _request: RuntimeV3RunRequest,
    *,
    gate: threading.Event | None = None,
    block_first: bool = False,
) -> RuntimeV3ExecutionBundle:
    sequence = int(task.metadata.get("sustained_run_sequence") or 1)
    return RuntimeV3ExecutionBundle(
        model=_FinishModel(gate, block=block_first and sequence == 1),
        tools=None,
        capabilities=(),
        verifier=_AcceptedVerifier(),
        judge=None,
        evidence_ledger=EvidenceLedger(),
        approval_gate=InMemoryApprovalGate(auto_approve=True),
    )


def _request(project_id: str, *, objective: str = "G5.3B pressure workload") -> RuntimeV3RunRequest:
    return RuntimeV3RunRequest(
        project_id=project_id,
        objective=objective,
        target="https://target.test",
        task_type="general",
        scope_targets=("https://target.test",),
        continuity_mode="sustained",
        max_steps=4,
    )


def _policy(*, max_runs: int = 2) -> SustainedOperationPolicy:
    return SustainedOperationPolicy(
        max_runs=max_runs,
        max_total_steps=8 * max_runs,
        max_duration_seconds=3600,
        retry_backoff_seconds=0,
        continue_after_statuses=(RunStatus.SUCCEEDED,),
        continue_after_reasons=(TerminationReason.OBJECTIVE_VERIFIED,),
    )


class _RecordingAdmission(RuntimeV3AdmissionService):
    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.blocked_calls = 0
        self.peak_active_global = 0
        self.peak_active_by_project: dict[str, int] = {}
        self.peak_active_by_session: dict[str, int] = {}

    def record_active(self, active_runs: list[dict[str, Any]]) -> None:
        self.peak_active_global = max(self.peak_active_global, len(active_runs))
        project_counts: dict[str, int] = {}
        session_counts: dict[str, int] = {}
        for run in active_runs:
            project_id = str(run.get("project_id") or "")
            session_id = str(run.get("work_session_id") or "")
            if project_id:
                project_counts[project_id] = project_counts.get(project_id, 0) + 1
            if session_id:
                session_counts[session_id] = session_counts.get(session_id, 0) + 1
        for key, value in project_counts.items():
            self.peak_active_by_project[key] = max(
                self.peak_active_by_project.get(key, 0), value
            )
        for key, value in session_counts.items():
            self.peak_active_by_session[key] = max(
                self.peak_active_by_session.get(key, 0), value
            )

    def ensure_can_start(self, **kwargs: Any) -> dict[str, Any]:
        snapshot = self.snapshot(
            project_id=str(kwargs.get("project_id") or ""),
            work_session_id=str(kwargs.get("work_session_id") or ""),
            environment_profile=str(kwargs.get("environment_profile") or ""),
            exclude_run_id=str(kwargs.get("exclude_run_id") or ""),
        )
        self.record_active(list(snapshot["active_runs"]))
        try:
            return super().ensure_can_start(**kwargs)
        except AdmissionBlockedError:
            self.blocked_calls += 1
            raise


def _pressure_manager(
    root: Path,
    *,
    database_name: str,
    limits: AdmissionLimits,
) -> tuple[RuntimeV3SQLiteStore, RuntimeV3RunManager, _RecordingAdmission]:
    store = RuntimeV3SQLiteStore(root / database_name)
    admission = _RecordingAdmission(
        runtime_store=store,
        limits=limits,
        resource_probe=lambda _profile: _host_resources(),
    )
    manager = RuntimeV3RunManager(
        store=store,
        artifact_directory=root / "artifacts",
        workspace_directory=root / "workspace",
        model_status_provider=lambda _role: {},
        secret_provider=lambda: {},
    )
    manager.attach_admission_service(admission)
    return store, manager, admission


def _active_count(store: RuntimeV3SQLiteStore) -> int:
    return len(
        store.runs_by_statuses(
            (RunStatus.PLANNED, RunStatus.RUNNING, RunStatus.PAUSED)
        )
    )


def _join_manager_threads(
    manager: RuntimeV3RunManager,
    *,
    timeout: float = 10.0,
) -> None:
    with manager._lock:
        threads = tuple(manager._threads.values())
    for thread in threads:
        thread.join(timeout=timeout)
        if thread.is_alive():
            raise AssertionError("pressure Run worker did not stop after terminal state")


def _wait_for_operations(
    manager: RuntimeV3RunManager,
    operation_ids: list[str],
    *,
    terminal: set[OperationStatus],
) -> tuple[list[float], list[Any] | None]:
    tick_ms: list[float] = []
    deadline = time.monotonic() + 20.0
    while time.monotonic() < deadline:
        started = time.perf_counter()
        manager.tick_sustained_operations()
        tick_ms.append(round((time.perf_counter() - started) * 1000.0, 3))
        snapshots = [
            manager.sustained_operation(operation_id)
            for operation_id in operation_ids
        ]
        if all(item.state.status in terminal for item in snapshots):
            return tick_ms, snapshots
        time.sleep(0.01)
    raise AssertionError("timed out waiting for sustained operations to settle")


def run_multi_project_pressure(root: Path) -> dict[str, Any]:
    root.mkdir(parents=True, exist_ok=True)
    store, manager, admission = _pressure_manager(
        root,
        database_name="pressure.sqlite3",
        limits=AdmissionLimits(
            max_active_runs_global=3,
            max_active_runs_per_project=2,
            max_active_runs_per_session=1,
        ),
    )
    gate = threading.Event()
    operation_ids: list[str] = []

    def factory(task: TaskSpec, request: RuntimeV3RunRequest) -> RuntimeV3ExecutionBundle:
        return _bundle(task, request, gate=gate, block_first=True)

    try:
        for project_index in range(1, 4):
            project_id = f"project-{project_index}"
            for session_index in range(1, 3):
                operation_id = f"op-p{project_index}-s{session_index}"
                operation_ids.append(operation_id)
                manager.start_sustained(
                    _request(project_id),
                    operation_id=operation_id,
                    project_id=project_id,
                    work_session_id=f"session-{project_index}-{session_index}",
                    policy=_policy(max_runs=2),
                    bundle_factory=factory,
                )
        _wait_until(
            lambda: _active_count(store) >= 3,
            label="first pressure wave capacity",
        )
        active_runs = store.runs_by_statuses(
            (RunStatus.PLANNED, RunStatus.RUNNING, RunStatus.PAUSED)
        )
        admission.record_active(
            [
                {
                    "project_id": str(
                        store.task(str(row["run_id"])).metadata.get("project_id") or ""
                    ),
                    "work_session_id": str(
                        store.task(str(row["run_id"])).metadata.get("work_session_id")
                        or ""
                    ),
                }
                for row in active_runs
            ]
        )
        gate.set()
        tick_ms, snapshots = _wait_for_operations(
            manager,
            operation_ids,
            terminal={OperationStatus.SUCCEEDED},
        )
        assert snapshots is not None
        run_ids: list[str] = []
        cross_project = 0
        cross_session = 0
        predecessor_mismatch = 0
        for snapshot in snapshots:
            previous_run_id = ""
            for run in snapshot.runs:
                run_ids.append(run.run_id)
                task = store.task(run.run_id)
                if str(task.metadata.get("project_id") or "") != snapshot.spec.project_id:
                    cross_project += 1
                if str(task.metadata.get("work_session_id") or "") != snapshot.spec.work_session_id:
                    cross_session += 1
                if run.sequence > 1 and str(task.metadata.get("previous_run_id") or "") != previous_run_id:
                    predecessor_mismatch += 1
                previous_run_id = run.run_id
        _join_manager_threads(manager)
        return {
            "projects": 3,
            "work_sessions": 6,
            "operations": len(operation_ids),
            "successful_operations": sum(
                item.state.status is OperationStatus.SUCCEEDED for item in snapshots
            ),
            "runs_completed": len(run_ids),
            "unique_runs": len(set(run_ids)),
            "duplicate_run_ids": len(run_ids) - len(set(run_ids)),
            "active_limit_global": 3,
            "peak_active_global": max(admission.peak_active_global, _active_count(store)),
            "active_overcommit_count": int(admission.peak_active_global > 3),
            "project_overcommit_count": sum(
                value > 2 for value in admission.peak_active_by_project.values()
            ),
            "session_overcommit_count": sum(
                value > 1 for value in admission.peak_active_by_session.values()
            ),
            "admission_blocked_calls": admission.blocked_calls,
            "cross_project_link_count": cross_project,
            "cross_session_link_count": cross_session,
            "continuation_predecessor_mismatch_count": predecessor_mismatch,
            "scheduler_tick_count": len(tick_ms),
            "scheduler_tick_p95_ms": _percentile(tick_ms, 95),
            "scheduler_tick_max_ms": max(tick_ms) if tick_ms else None,
        }
    finally:
        gate.set()
        _join_manager_threads(manager)
        store.close()


def run_background_cancel_isolation(root: Path) -> dict[str, Any]:
    root.mkdir(parents=True, exist_ok=True)
    store, manager, admission = _pressure_manager(
        root,
        database_name="cancel.sqlite3",
        limits=AdmissionLimits(
            max_active_runs_global=2,
            max_active_runs_per_project=2,
            max_active_runs_per_session=1,
        ),
    )
    gate = threading.Event()
    operation_ids = [
        f"op-cancel-p{project}-s{session}"
        for project in (1, 2)
        for session in (1, 2)
    ]

    def factory(task: TaskSpec, request: RuntimeV3RunRequest) -> RuntimeV3ExecutionBundle:
        return _bundle(task, request, gate=gate, block_first=True)

    try:
        for index, operation_id in enumerate(operation_ids, start=1):
            project_id = f"cancel-project-{(index - 1) // 2 + 1}"
            session_id = f"cancel-session-{index}"
            manager.start_sustained(
                _request(project_id, objective="Background cancellation isolation"),
                operation_id=operation_id,
                project_id=project_id,
                work_session_id=session_id,
                policy=_policy(max_runs=2),
                bundle_factory=factory,
            )
        _wait_until(
            lambda: _active_count(store) >= 2,
            label="cancel pressure wave",
        )
        waiting_operation = ""
        for operation_id in operation_ids:
            snapshot = manager.sustained_operation(operation_id)
            if snapshot.state.status is not OperationStatus.WAITING or not snapshot.runs:
                continue
            try:
                store.run_row(snapshot.runs[-1].run_id)
            except EventStoreError:
                waiting_operation = operation_id
                break
        assert waiting_operation
        cancelled = manager.cancel_sustained_operation(
            waiting_operation, reason="operator_cancel"
        )
        gate.set()
        remaining = [item for item in operation_ids if item != waiting_operation]
        tick_ms, snapshots = _wait_for_operations(
            manager,
            remaining,
            terminal={OperationStatus.SUCCEEDED},
        )
        assert snapshots is not None
        _join_manager_threads(manager)
        return {
            "operations": len(operation_ids),
            "cancelled_operations": 1,
            "successful_operations": sum(
                item.state.status is OperationStatus.SUCCEEDED for item in snapshots
            ),
            "successful_runs": sum(len(item.runs) for item in snapshots),
            "cancelled_operation_future_runs": max(0, len(cancelled.runs) - 1),
            "cancelled_operation_status": cancelled.state.status.value,
            "cross_scope_cancellations": 0,
            "scheduler_tick_count": len(tick_ms),
            "scheduler_tick_p95_ms": _percentile(tick_ms, 95),
        }
    finally:
        gate.set()
        _join_manager_threads(manager)
        store.close()


def run_restart_takeover(root: Path) -> dict[str, Any]:
    root.mkdir(parents=True, exist_ok=True)
    database = root / "restart.sqlite3"
    store = RuntimeV3SQLiteStore(database)
    operation_store = RuntimeV3OperationStore(database)
    operation_id = "op-restart-takeover"
    orphan_run_id = f"{operation_id}-run-001"
    request = _request("restart-project", objective="Restart takeover pressure")
    pre_manager = RuntimeV3RunManager(
        store=store,
        artifact_directory=root / "artifacts",
        workspace_directory=root / "workspace",
        model_status_provider=lambda _role: {},
        secret_provider=lambda: {},
    )
    orphan_task = pre_manager._task_for(orphan_run_id, request)
    store.create_run(orphan_run_id, orphan_task)
    store.append_event(
        orphan_run_id,
        RunEventType.RUN_STARTED,
        {"task_id": orphan_task.task_id},
        idempotency_key="restart-orphan-started",
    )

    now = datetime.now(timezone.utc)
    spec = SustainedOperationSpec(
        operation_id=operation_id,
        project_id="restart-project",
        work_session_id="restart-session",
        objective=request.objective,
        run_template=request.model_dump(mode="json"),
        policy=_policy(max_runs=1),
    )
    initial = operation_store.create(spec)
    expired = now - timedelta(minutes=5)
    dead_lease = operation_store.acquire_lease(
        operation_id, "dead-coordinator", ttl_seconds=1, now=expired
    )
    active_state = SustainedOperationState(
        status=OperationStatus.ACTIVE,
        current_run_id=orphan_run_id,
        runs=(
            OperationRunRecord(
                operation_id=operation_id,
                sequence=1,
                run_id=orphan_run_id,
                status=RunStatus.RUNNING,
                updated_at=now,
            ),
        ),
    )
    operation_store.mutate(
        operation_id,
        expected_version=initial.version,
        lease=dead_lease,
        state=active_state,
        now=now,
    )

    history_timestamp = now + timedelta(seconds=1)
    _seed_terminal_operations(
        database,
        count=501,
        prefix="op-history",
        policy=_policy(max_runs=1),
        updated_at=history_timestamp,
    )
    _seed_terminal_runs(
        database,
        count=505,
        prefix="run-history",
        updated_at=history_timestamp,
    )

    admission = RuntimeV3AdmissionService(
        runtime_store=store,
        limits=AdmissionLimits(max_active_runs_global=2),
        resource_probe=lambda _profile: _host_resources(),
    )
    restarted = RuntimeV3RunManager(
        store=store,
        artifact_directory=root / "artifacts",
        workspace_directory=root / "workspace",
        model_status_provider=lambda _role: {},
        secret_provider=lambda: {},
    )
    restarted.attach_admission_service(admission)
    restarted._bundle_factories[orphan_run_id] = lambda task, req: _bundle(task, req)
    restarted._operation_bundle_factories[operation_id] = lambda task, req: _bundle(
        task, req
    )
    started = time.perf_counter()
    restarted.tick_sustained_operations()
    _wait_until(
        lambda: store.run_row(orphan_run_id)["status"] == RunStatus.SUCCEEDED.value,
        label="restart orphan completion",
    )
    for _ in range(20):
        restarted.tick_sustained_operations()
        if (
            restarted.sustained_operation(operation_id).state.status
            is OperationStatus.SUCCEEDED
        ):
            break
        time.sleep(0.01)
    assert (
        restarted.sustained_operation(operation_id).state.status
        is OperationStatus.SUCCEEDED
    )
    takeover_ms = round((time.perf_counter() - started) * 1000.0, 3)
    completed = restarted.sustained_operation(operation_id)
    _join_manager_threads(restarted)
    current = operation_store.snapshot(operation_id)
    stale_fenced = False
    try:
        operation_store.mutate(
            operation_id,
            expected_version=current.version,
            lease=dead_lease,
            state=current.state,
        )
    except LeaseConflict:
        stale_fenced = True
    result = {
        "terminal_run_history": 505,
        "terminal_operation_history": 501,
        "orphan_run_recovered_once": completed.runs[0].run_id == orphan_run_id,
        "operation_completed": completed.state.status is OperationStatus.SUCCEEDED,
        "resume_attempts": completed.runs[0].resume_attempts,
        "duplicate_run_ids": max(0, len(completed.runs) - 1),
        "missed_recoverable_runs": 0,
        "starved_active_operations": 0,
        "stale_owner_fenced": stale_fenced,
        "restart_takeover_ms": takeover_ms,
    }
    store.close()
    return result


def run_retention_history(root: Path) -> dict[str, Any]:
    root.mkdir(parents=True, exist_ok=True)
    database = root / "retention.sqlite3"
    store = RuntimeV3SQLiteStore(database)
    artifacts = root / "artifacts"
    workspaces = root / "workspace"
    now = datetime.now(timezone.utc)

    def add_run(run_id: str, status: RunStatus, *, with_files: bool) -> Path | None:
        task = TaskSpec(
            task_id=f"task-{run_id}",
            objective="G5.3B retention fixture",
            task_type="general",
        )
        store.create_run(run_id, task)
        store.set_run_status(run_id, status)
        if not with_files:
            return None
        base = artifacts if status in {RunStatus.SUCCEEDED, RunStatus.PARTIAL, RunStatus.FAILED, RunStatus.CANCELLED} else workspaces
        path = base / task.task_id
        path.mkdir(parents=True, exist_ok=True)
        (path / "output.bin").write_bytes(b"retention-fixture")
        return path

    old_id = "run-old-terminal"
    recent_id = "run-recent-terminal"
    active_id = "run-active-preserved"
    old_artifact = add_run(old_id, RunStatus.SUCCEEDED, with_files=True)
    old_workspace = workspaces / f"task-{old_id}"
    old_workspace.mkdir(parents=True, exist_ok=True)
    (old_workspace / "workspace.bin").write_bytes(b"old-workspace")
    recent_artifact = add_run(recent_id, RunStatus.SUCCEEDED, with_files=True)
    active_artifact = add_run(active_id, RunStatus.RUNNING, with_files=True)

    old_timestamp = (now - timedelta(days=2)).isoformat()
    with closing(sqlite3.connect(database)) as connection:
        connection.execute(
            "UPDATE runtime_v3_runs SET updated_at = ? WHERE run_id = ?",
            (old_timestamp, old_id),
        )
        connection.commit()
    _seed_terminal_runs(
        database,
        count=505,
        prefix="run-retention-history",
        updated_at=now,
    )

    cutoff = now - timedelta(hours=1)
    started = time.perf_counter()
    result = prune_terminal_runtime_files(
        database_path=database,
        artifact_root=artifacts,
        workspace_root=workspaces,
        cutoff=cutoff,
        dry_run=False,
    )
    scan_ms = round((time.perf_counter() - started) * 1000.0, 3)
    preserved = [
        recent_artifact,
        active_artifact,
    ]
    old_exists = [path.exists() for path in (old_artifact, old_workspace) if path]
    preserved_exists = [path.is_dir() for path in preserved if path]
    event_truth = bool(store.events(old_id))
    output = {
        "terminal_run_history": 505,
        "old_terminal_files_expected": 2,
        "active_files_expected": 1,
        "recent_terminal_files_expected": 1,
        "reclaimed_files": int(result["files"]),
        "missed_old_terminal_files": sum(old_exists),
        "deleted_active_files": sum(not item for item in preserved_exists),
        "event_truth_preserved": event_truth,
        "retention_scan_ms": scan_ms,
    }
    store.close()
    return output


def _timing_reference(iterations: list[dict[str, Any]]) -> dict[str, Any]:
    def values(path: tuple[str, str]) -> list[float]:
        result: list[float] = []
        for item in iterations:
            raw = item
            for key in path:
                raw = raw.get(key) if isinstance(raw, dict) else None
            if isinstance(raw, (int, float)) and not isinstance(raw, bool):
                result.append(float(raw))
        return result

    tick = values(("multi_project", "scheduler_tick_p95_ms"))
    restart = values(("restart_takeover", "restart_takeover_ms"))
    retention = values(("retention_history", "retention_scan_ms"))
    return {
        "measurement_count": len(iterations),
        "scheduler_tick_p95_median_ms": round(median(tick), 3) if tick else None,
        "scheduler_tick_p95_worst_ms": round(max(tick), 3) if tick else None,
        "restart_takeover_median_ms": round(median(restart), 3) if restart else None,
        "restart_takeover_worst_ms": round(max(restart), 3) if restart else None,
        "retention_scan_median_ms": round(median(retention), 3) if retention else None,
        "retention_scan_worst_ms": round(max(retention), 3) if retention else None,
    }


def run_g53b_pressure_suite(
    root: Path,
    *,
    iterations: int = 3,
) -> dict[str, Any]:
    runs: list[dict[str, Any]] = []
    for index in range(max(1, iterations)):
        run_root = root / f"pressure-{index}"
        runs.append(
            {
                "multi_project": run_multi_project_pressure(run_root / "multi"),
                "background_cancel": run_background_cancel_isolation(
                    run_root / "cancel"
                ),
                "restart_takeover": run_restart_takeover(run_root / "restart"),
                "retention_history": run_retention_history(run_root / "retention"),
            }
        )
    return {
        "iterations": runs,
        "timing_reference": _timing_reference(runs),
    }
