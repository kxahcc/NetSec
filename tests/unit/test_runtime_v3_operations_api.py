from __future__ import annotations

import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient


ROOT = Path(__file__).resolve().parents[2]
for relative in ("packages/contracts", "services/control_plane"):
    sys.path.insert(0, str(ROOT / relative))

from agent.runtime import (  # noqa: E402
    EventStoreError,
    OperationRunRecord,
    OperationStatus,
    OperationWait,
    OperationWaitKind,
    RuntimeV3SQLiteStore,
    SustainedOperationPolicy,
    SustainedOperationSnapshot,
    SustainedOperationSpec,
    SustainedOperationState,
)
from agent.runtime.event_store import RunEventType  # noqa: E402
from netsec_control_plane.route_runtime_v3_operations import (  # noqa: E402
    register_runtime_v3_operation_routes,
)
from netsec_control_plane.runtime_v3_operation_views import (  # noqa: E402
    build_sustained_operation_view,
)
from netsec_runtime_v3_contracts import RunStatus, TaskSpec  # noqa: E402


def _snapshot(
    *,
    operation_id: str = "op-1",
    project_id: str = "proj-1",
    status: OperationStatus = OperationStatus.WAITING,
    run_id: str = "run-op-1",
) -> SustainedOperationSnapshot:
    created = datetime(2026, 12, 23, 12, 0, tzinfo=timezone.utc)
    return SustainedOperationSnapshot(
        spec=SustainedOperationSpec(
            operation_id=operation_id,
            project_id=project_id,
            work_session_id="ws-op-1",
            objective="Continuously assess the authorized surface.",
            run_template={
                "task_type": "recon",
                "target_context": "live",
                "continuity_mode": "sustained",
                "preset_id": "assessment",
                "environment_profile": "kali-full",
            },
            policy=SustainedOperationPolicy(
                max_runs=4,
                max_total_steps=20,
                max_duration_seconds=3600,
                max_resume_attempts=2,
                retry_backoff_seconds=15,
            ),
        ),
        state=SustainedOperationState(
            status=status,
            current_run_id=run_id,
            total_steps=1,
            runs=(
                OperationRunRecord(
                    operation_id=operation_id,
                    sequence=1,
                    run_id=run_id,
                    status=RunStatus.RUNNING,
                    step_count=1,
                    updated_at=created,
                ),
            ),
            wait=OperationWait(
                kind=OperationWaitKind.SIGNAL,
                signal="approval_decided",
                reason="approval pending",
            ),
        ),
        version=2,
        created_at=created,
        updated_at=created + timedelta(seconds=30),
    )


def _run_store(tmp_path: Path, run_id: str = "run-op-1") -> RuntimeV3SQLiteStore:
    store = RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3")
    task = TaskSpec(
        task_id=f"task-{run_id}",
        objective="Continuously assess the authorized surface.",
        task_type="recon",
        metadata={"project_id": "proj-1"},
    )
    store.create_run(run_id, task)
    store.append_event(run_id, RunEventType.RUN_STARTED, {}, idempotency_key="start")
    store.append_event(run_id, RunEventType.STEP_COMPLETED, {}, idempotency_key="step-1")
    store.append_event(
        run_id,
        RunEventType.MUTATION_STARTED,
        {"mutation_id": "mutation-1"},
        idempotency_key="mutation-start",
    )
    store.append_event(run_id, RunEventType.STEP_COMPLETED, {}, idempotency_key="step-2")
    store.append_event(
        run_id,
        RunEventType.RUN_FINISHED,
        {"status": "partial", "reason": "cleanup_unverified"},
        idempotency_key="finish",
    )
    return store


def test_sustained_operation_view_projects_budget_wait_and_cleanup(tmp_path: Path) -> None:
    store = _run_store(tmp_path)
    snapshot = _snapshot()
    view = build_sustained_operation_view(
        snapshot,
        runtime_store=store,
        now=snapshot.created_at + timedelta(seconds=60),
    )

    assert view.operation_id == "op-1"
    assert view.project_id == "proj-1"
    assert view.status == "waiting"
    assert view.task_type == "recon"
    assert view.target_context == "live"
    assert view.continuity_mode == "sustained"
    assert view.current_run_id == "run-op-1"
    assert view.current_run_status == "partial"
    assert view.current_run_terminal_reason == "cleanup_unverified"
    assert view.wait.kind == "signal"
    assert view.wait.signal == "approval_decided"
    assert view.budget.runs_started == 1
    assert view.budget.max_runs == 4
    assert view.budget.remaining_runs == 3
    assert view.budget.total_steps == 2
    assert view.budget.remaining_steps == 18
    assert view.budget.elapsed_seconds == 60
    assert view.budget.remaining_seconds == 3540
    assert view.cleanup.pending_run_ids == ("run-op-1",)
    assert view.cleanup.unverified_run_ids == ("run-op-1",)
    assert view.cleanup.clear is False
    assert view.can_pause is True
    assert view.can_cancel is True
    assert view.can_signal is True
    assert view.can_resume is False
    assert view.runs[0].step_count == 2
    assert view.runs[0].cleanup_pending is True
    store.close()


class _FakeManager:
    def __init__(self, snapshots: tuple[SustainedOperationSnapshot, ...]) -> None:
        self.snapshots = {item.spec.operation_id: item for item in snapshots}
        self.calls: list[tuple[str, str, object]] = []

    def sustained_operation(self, operation_id: str) -> SustainedOperationSnapshot:
        try:
            return self.snapshots[operation_id]
        except KeyError as exc:
            raise EventStoreError(
                f"unknown sustained operation: {operation_id}"
            ) from exc

    def list_sustained_operations(
        self,
        *,
        include_terminal: bool = False,
    ) -> tuple[SustainedOperationSnapshot, ...]:
        del include_terminal
        return tuple(self.snapshots.values())

    def _update(
        self,
        operation_id: str,
        *,
        status: OperationStatus,
    ) -> SustainedOperationSnapshot:
        snapshot = self.sustained_operation(operation_id)
        updated = snapshot.model_copy(
            update={
                "state": snapshot.state.model_copy(update={"status": status}),
                "version": snapshot.version + 1,
                "updated_at": snapshot.updated_at + timedelta(seconds=1),
            }
        )
        self.snapshots[operation_id] = updated
        return updated

    def pause_sustained_operation(
        self,
        operation_id: str,
        *,
        reason: str = "operator_request",
    ) -> SustainedOperationSnapshot:
        self.calls.append(("pause", operation_id, reason))
        return self._update(operation_id, status=OperationStatus.PAUSED)

    def resume_sustained_operation(
        self,
        operation_id: str,
        *,
        max_total_steps: int | None = None,
    ) -> SustainedOperationSnapshot:
        self.calls.append(("resume", operation_id, max_total_steps))
        return self._update(operation_id, status=OperationStatus.ACTIVE)

    def cancel_sustained_operation(
        self,
        operation_id: str,
        *,
        reason: str = "operator_cancel",
    ) -> SustainedOperationSnapshot:
        self.calls.append(("cancel", operation_id, reason))
        return self._update(operation_id, status=OperationStatus.CANCELLED)

    def signal_sustained_operation(
        self,
        operation_id: str,
        signal: str,
    ) -> SustainedOperationSnapshot:
        self.calls.append(("signal", operation_id, signal))
        return self._update(operation_id, status=OperationStatus.ACTIVE)


def test_sustained_operation_routes_authorize_filter_and_control(tmp_path: Path) -> None:
    store = _run_store(tmp_path)
    manager = _FakeManager(
        (
            _snapshot(),
            _snapshot(
                operation_id="op-2",
                project_id="proj-2",
                run_id="run-op-2",
            ),
        )
    )

    def authorize(_request, project_id: str) -> None:
        if project_id != "proj-1":
            raise HTTPException(status_code=403, detail="project denied")

    app = FastAPI()
    register_runtime_v3_operation_routes(
        app,
        manager=manager,
        runtime_store=store,
        project_authorizer=authorize,
    )
    client = TestClient(app)

    listed = client.get("/runtime-v3/projects/proj-1/operations")
    assert listed.status_code == 200, listed.text
    payload = listed.json()
    assert payload["total"] == 1
    assert payload["operations"][0]["operation_id"] == "op-1"
    assert payload["operations"][0]["cleanup"]["unverified_run_ids"] == ["run-op-1"]

    detail = client.get("/runtime-v3/operations/op-1")
    assert detail.status_code == 200, detail.text
    assert detail.json()["budget"]["max_total_steps"] == 20

    forbidden = client.get("/runtime-v3/operations/op-2")
    assert forbidden.status_code == 403

    missing = client.get("/runtime-v3/operations/missing")
    assert missing.status_code == 404

    paused = client.post(
        "/runtime-v3/operations/op-1:pause",
        json={"reason": "operator pause"},
    )
    assert paused.status_code == 200, paused.text
    assert paused.json()["status"] == "paused"
    assert paused.json()["can_resume"] is True

    resumed = client.post(
        "/runtime-v3/operations/op-1:resume",
        json={"max_total_steps": 32},
    )
    assert resumed.status_code == 200, resumed.text
    assert resumed.json()["status"] == "active"

    signaled = client.post(
        "/runtime-v3/operations/op-1:signal",
        json={"signal": "approval_decided"},
    )
    assert signaled.status_code == 200, signaled.text

    cancelled = client.post(
        "/runtime-v3/operations/op-1:cancel",
        json={"reason": "operator cancel"},
    )
    assert cancelled.status_code == 200, cancelled.text
    assert cancelled.json()["status"] == "cancelled"
    assert manager.calls == [
        ("pause", "op-1", "operator pause"),
        ("resume", "op-1", 32),
        ("signal", "op-1", "approval_decided"),
        ("cancel", "op-1", "operator cancel"),
    ]
    store.close()
