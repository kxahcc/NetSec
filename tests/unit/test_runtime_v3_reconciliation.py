from __future__ import annotations

import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_agent_framework.runtime_v3 import RuntimeV3SQLiteStore  # noqa: E402
from netsec_control_plane import (  # noqa: E402
    EngagementCreateRequest,
    InMemoryControlPlaneStore,
)
from netsec_control_plane.agent_runtime import (  # noqa: E402
    AgentRuntimeTaskCreateRequest,
    build_runtime_explicit_tasks,
    task_from_create_request,
)
from netsec_control_plane.runtime_v3_reconciliation import (  # noqa: E402
    RuntimeV3ControlPlaneReconciler,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    RunEventType,
    RunStatus,
    TaskSpec,
    TerminationReason,
)


def _control_store() -> InMemoryControlPlaneStore:
    store = InMemoryControlPlaneStore()
    store.create_engagement(
        EngagementCreateRequest(
            engagement_id="eng-reconcile",
            root_domains=("target.test",),
        )
    )
    return store


def _task(
    *,
    run_id: str,
    task_id: str,
    metadata: dict[str, object] | None = None,
) -> TaskSpec:
    return TaskSpec(
        task_id=f"v3-{run_id}",
        objective="Inspect the authorized target.",
        task_type="general",
        target="https://target.test",
        metadata={
            "engagement_id": "eng-reconcile",
            "control_plane_task_id": task_id,
            "control_plane_mission_id": "mission-reconcile",
            "control_plane_conversation_id": "conversation-reconcile",
            **(metadata or {}),
        },
    )


def _seed_control_task(
    store: InMemoryControlPlaneStore,
    *,
    run_id: str,
    status: str = "running",
):
    task = task_from_create_request(
        engagement_id="eng-reconcile",
        current_phase="runtime_v3",
        request=AgentRuntimeTaskCreateRequest(
            agent_role="supervisor",
            status=status,
            mission_id="mission-reconcile",
            conversation_id="conversation-reconcile",
            title="Runtime V3 reconciliation",
            objective="Inspect the authorized target.",
            phase="runtime_v3",
            worker_kind="supervisor",
            actor_id="runtime_v3",
            metadata={
                "execution_owner": "runtime_v3",
                "runtime_v3_run_id": run_id,
                "runtime_v3_status": status,
            },
        ),
    )
    store.append_event(
        "eng-reconcile",
        event_type="agent_runtime.task_created",
        actor="runtime_v3",
        mission_id=task.mission_id,
        conversation_id=task.conversation_id,
        payload={"task": task.model_dump(mode="json")},
    )
    return task


def _tasks(store: InMemoryControlPlaneStore):
    return build_runtime_explicit_tasks(
        engagement_id="eng-reconcile",
        events=store.list_events("eng-reconcile"),
        current_phase="runtime_v3",
    )


def test_terminal_v3_truth_repairs_a_stale_control_plane_task(tmp_path: Path) -> None:
    runtime_store = RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3")
    control_store = _control_store()
    control_task = _seed_control_task(
        control_store,
        run_id="run-terminal",
        status="cancelled",
    )
    runtime_store.create_run(
        "run-terminal",
        _task(run_id="run-terminal", task_id=control_task.task_id),
    )
    runtime_store.append_event(
        "run-terminal",
        RunEventType.RUN_STARTED,
        {"task_id": "v3-run-terminal"},
        idempotency_key="start",
    )
    runtime_store.append_event(
        "run-terminal",
        RunEventType.RUN_FINISHED,
        {
            "status": RunStatus.SUCCEEDED.value,
            "reason": TerminationReason.OBJECTIVE_VERIFIED.value,
        },
        idempotency_key="finish",
    )
    reconciler = RuntimeV3ControlPlaneReconciler(
        runtime_store=runtime_store,
        control_store=control_store,
    )

    result = reconciler.reconcile_run("run-terminal")

    assert result.changed is True
    task = next(item for item in _tasks(control_store) if item.task_id == control_task.task_id)
    assert task.status == "completed"
    assert task.runtime_v3_run_id == "run-terminal"
    assert task.metadata["runtime_v3_status"] == "succeeded"
    event_count = len(control_store.list_events("eng-reconcile"))
    assert reconciler.reconcile_run("run-terminal").changed is False
    assert len(control_store.list_events("eng-reconcile")) == event_count


def test_reconciliation_projects_a_missing_compatibility_task(tmp_path: Path) -> None:
    runtime_store = RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3")
    control_store = _control_store()
    runtime_store.create_run(
        "run-missing-task",
        _task(run_id="run-missing-task", task_id="control-missing"),
    )
    runtime_store.append_event(
        "run-missing-task",
        RunEventType.RUN_FINISHED,
        {
            "status": RunStatus.FAILED.value,
            "reason": TerminationReason.PROVIDER_FAILED.value,
        },
        idempotency_key="finish",
    )
    reconciler = RuntimeV3ControlPlaneReconciler(
        runtime_store=runtime_store,
        control_store=control_store,
    )

    result = reconciler.reconcile_run("run-missing-task")

    assert result.changed is True
    task = next(item for item in _tasks(control_store) if item.task_id == "control-missing")
    assert task.status == "failed"
    assert task.runtime_v3_run_id == "run-missing-task"
    assert task.metadata["runtime_v3_run_id"] == "run-missing-task"


def test_reconciliation_leaves_a_consistent_nonterminal_projection_untouched(
    tmp_path: Path,
) -> None:
    runtime_store = RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3")
    control_store = _control_store()
    control_task = _seed_control_task(control_store, run_id="run-active")
    runtime_store.create_run(
        "run-active",
        _task(run_id="run-active", task_id=control_task.task_id),
    )
    runtime_store.append_event(
        "run-active",
        RunEventType.RUN_STARTED,
        {"task_id": "v3-run-active"},
        idempotency_key="start",
    )
    reconciler = RuntimeV3ControlPlaneReconciler(
        runtime_store=runtime_store,
        control_store=control_store,
    )
    before = len(control_store.list_events("eng-reconcile"))

    result = reconciler.reconcile_run("run-active")

    assert result.changed is False
    assert len(control_store.list_events("eng-reconcile")) == before
