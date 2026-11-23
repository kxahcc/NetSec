"""A terminal Host run may not leave work behind (F66).

Why this exists (r21, 2026-09-16): the run reached terminal state at 14:46 and
kept minting ``retry.report_writer.*`` tasks until 02:33 the next day -- 178 of
them, 154 still ``ready``.  Two rules were missing:

* **I-A closure**: a run may not *declare* itself terminal while tasks that
  belong to it are still non-terminal.  Leftovers must be closed explicitly
  (``cancelled`` + a reason) or the run must stay open and say who can drive it.
* **I-B no writes after terminal**: once a run is terminal, creating /
  re-dispatching / retrying tasks for it must be rejected with a structured
  reason.  The only legal path back is an explicit "reopen the run" action.

The daemon's hygiene sweep already closes leftovers on a finished engagement,
but it deliberately *exempts* closure tasks ("so they can still run").  Without
these two rules that exemption is an unbounded leak: the exemption is only
legitimate while the run is still open.
"""

from __future__ import annotations

import sys
from pathlib import Path
from uuid import uuid4

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "web-intel-agent"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "skill-service"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "knowledge-service"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))

from netsec_control_plane import EngagementCreateRequest, InMemoryControlPlaneStore  # noqa: E402
from netsec_control_plane.agent_runtime import (  # noqa: E402
    AgentRuntimeTaskCreateRequest,
    AgentRuntimeTaskLeaseRequest,
    _lightweight_context_window,
    build_runtime_explicit_tasks,
    open_tasks_for_run,
    task_from_create_request,
    task_with_lease,
)
from netsec_control_plane.host_scheduler import (  # noqa: E402
    HostRunLaunch,
    HostRunLaunchResult,
    HostRunScheduler,
)
from netsec_v2_contracts import (  # noqa: E402
    ContractViolation,
    HostRunRecord,
    HostRunStatus,
    PentestHandoff,
    PentestTarget,
    RunIsolation,
)


class _RunningExecutor:
    def start(self, record: HostRunRecord) -> HostRunLaunch:
        return HostRunLaunch(result=HostRunLaunchResult(status=HostRunStatus.RUNNING))


def _running_store() -> tuple[InMemoryControlPlaneStore, str, str]:
    store = InMemoryControlPlaneStore()
    engagement = store.create_engagement(
        EngagementCreateRequest(engagement_id=f"eng-terminal-{uuid4().hex[:8]}", root_domains=("example.test",))
    )
    namespace = f"host-terminal-{uuid4().hex[:8]}"
    handoff = PentestHandoff(
        handoff_id=f"handoff-{uuid4().hex[:8]}",
        source_package_id="pkg-terminal-closure",
        target=PentestTarget(asset_id="asset-1", host="www.example.test"),
        approved_asset_ids=("asset-1",),
        scope_snapshot=engagement.scope_snapshot,
        run_isolation=RunIsolation(
            run_namespace=namespace,
            evidence_namespace="evidence-terminal-closure",
            approval_queue_id="approval-terminal-closure",
        ),
    )
    record = HostRunRecord(
        run_id=namespace,
        engagement_id=engagement.engagement_id,
        handoff=handoff,
    )
    store.create_host_run(record, actor="operator")
    scheduler = HostRunScheduler(store, executor=_RunningExecutor())
    scheduler.start_host_run(engagement.engagement_id, record.run_id, actor="operator")
    return store, engagement.engagement_id, record.run_id


def _open_task_event(engagement_id: str, run_id: str) -> dict[str, object]:
    task = task_from_create_request(
        engagement_id=engagement_id,
        current_phase="host_pentest",
        request=AgentRuntimeTaskCreateRequest(
            agent_role="host_pentest",
            status="ready",
            title="closure task the run never finished",
            objective="Prove that a run cannot close while this task is open.",
            worker_kind="host_pentest",
            host_run_id=run_id,
            actor_id="operator",
        ),
    )
    return task.model_dump(mode="json")


def test_a_terminal_run_closes_the_tasks_it_still_owns() -> None:
    """I-A: terminal and the task board must agree -- leftovers are closed."""

    store, engagement_id, run_id = _running_store()
    task_id = _open_task_event(engagement_id, run_id)["task_id"]
    store.append_event(
        engagement_id,
        event_type="agent_runtime.task_created",
        actor="operator",
        payload={"task": _open_task_event(engagement_id, run_id)},
    )
    scheduler = HostRunScheduler(store, executor=_RunningExecutor())

    completed = scheduler.complete_host_run(engagement_id, run_id, actor="agent_runtime")

    assert completed.status is HostRunStatus.SUCCEEDED
    completion = [e for e in store.list_events(engagement_id) if e.event_type == "host_run.completed"][-1]
    assert completion.payload["terminal_closure_task_ids"] == [task_id]
    # The reading that must be zero: no non-terminal task owned by a terminal run.
    assert open_tasks_for_run(
        engagement_id=engagement_id,
        events=store.list_events(engagement_id),
        host_run_id=run_id,
    ) == ()
    closures = [
        event
        for event in store.list_events(engagement_id)
        if event.payload.get("update", {}).get("metadata", {}).get("terminal_closure")
    ]
    assert len(closures) == 1
    assert closures[0].payload["update"]["status"] == "cancelled"


def test_terminal_closure_releases_an_active_task_lease() -> None:
    store, engagement_id, run_id = _running_store()
    task = task_from_create_request(
        engagement_id=engagement_id,
        current_phase="host_pentest",
        request=AgentRuntimeTaskCreateRequest(
            agent_role="host_pentest",
            status="ready",
            title="leased run task",
            objective="Prove terminal closure releases its live lease.",
            worker_kind="host_pentest",
            host_run_id=run_id,
            actor_id="operator",
        ),
    )
    store.append_event(
        engagement_id,
        event_type="agent_runtime.task_created",
        actor="operator",
        payload={"task": task.model_dump(mode="json")},
    )
    leased = task_with_lease(
        task,
        AgentRuntimeTaskLeaseRequest(
            worker_id="worker-host",
            holder_id="worker-host",
            actor_id="worker-host",
        ),
    )
    store.append_event(
        engagement_id,
        event_type="agent_runtime.task_leased",
        actor="worker-host",
        payload={
            "task_id": task.task_id,
            "lease": leased.lease.model_dump(mode="json") if leased.lease else None,
            "note": "terminal race fixture",
        },
    )

    HostRunScheduler(store, executor=_RunningExecutor()).complete_host_run(
        engagement_id,
        run_id,
        actor="agent_runtime",
    )

    release_events = [
        event for event in store.list_events(engagement_id)
        if event.event_type == "agent_runtime.task_released"
        and event.payload.get("task_id") == task.task_id
    ]
    assert len(release_events) == 1
    assert release_events[0].payload["lease"]["status"] == "released"
    assert release_events[0].payload["metadata"]["terminal_closure"] is True


def test_terminal_closure_releases_a_lease_left_on_an_already_failed_task() -> None:
    """A failed task is terminal work, but its lease is still a live resource.

    R161 finished the Host task as ``failed`` before the scheduler closed the
    run.  ``open_tasks_for_run`` correctly excluded that terminal task, and the
    release branch therefore never ran: the run reported zero active tasks and
    one active lease.  Terminal closure must release leases on terminal rows
    without resurrecting their status.
    """

    store, engagement_id, run_id = _running_store()
    task = task_from_create_request(
        engagement_id=engagement_id,
        current_phase="host_pentest",
        request=AgentRuntimeTaskCreateRequest(
            agent_role="host_pentest",
            status="ready",
            title="failed run task with a live lease",
            objective="Prove terminal closure releases a lease after task failure.",
            worker_kind="host_pentest",
            host_run_id=run_id,
            actor_id="operator",
        ),
    )
    store.append_event(
        engagement_id,
        event_type="agent_runtime.task_created",
        actor="operator",
        payload={"task": task.model_dump(mode="json")},
    )
    leased = task_with_lease(
        task,
        AgentRuntimeTaskLeaseRequest(
            worker_id="worker-host",
            holder_id="worker-host",
            actor_id="worker-host",
        ),
    )
    store.append_event(
        engagement_id,
        event_type="agent_runtime.task_leased",
        actor="worker-host",
        payload={
            "task_id": task.task_id,
            "lease": leased.lease.model_dump(mode="json") if leased.lease else None,
        },
    )
    assert leased.lease is not None
    store.persist_runtime_lease(engagement_id, task.task_id, leased.lease)
    store.append_event(
        engagement_id,
        event_type="agent_runtime.task_updated",
        actor="worker-host",
        payload={
            "task_id": task.task_id,
            "update": {"status": "failed", "next_action": "inspect_host_run_recovery"},
        },
    )

    completed = HostRunScheduler(store, executor=_RunningExecutor()).complete_host_run(
        engagement_id,
        run_id,
        actor="agent_runtime",
        outcome=HostRunStatus.FAILED,
    )

    assert completed.status is HostRunStatus.FAILED
    assert store.load_runtime_lease(engagement_id, task.task_id).status == "released"
    tasks = build_runtime_explicit_tasks(
        engagement_id=engagement_id,
        events=store.list_events(engagement_id),
        current_phase="host_pentest",
        context_window=_lightweight_context_window(),
    )
    failed = next(row for row in tasks if row.task_id == task.task_id)
    assert failed.status == "failed"
    assert failed.lease is not None
    assert failed.lease.status == "released"


def test_a_terminal_host_run_rejects_new_tasks() -> None:
    """I-B: the write path refuses to bind work to a finished run."""

    store, engagement_id, run_id = _running_store()
    scheduler = HostRunScheduler(store, executor=_RunningExecutor())
    scheduler.complete_host_run(engagement_id, run_id, actor="agent_runtime")

    with pytest.raises(ContractViolation) as raised:
        scheduler.assert_accepts_new_tasks(engagement_id, run_id)

    assert "already terminal" in str(raised.value)
    assert run_id in str(raised.value)


def test_materializing_a_terminal_host_run_cannot_rearm_its_work() -> None:
    from fastapi.testclient import TestClient

    from netsec_control_plane import create_app

    client = TestClient(create_app())
    engagement_id = f"eng-terminal-materialize-{uuid4().hex[:8]}"
    client.post(
        "/engagements",
        json={
            "engagement_id": engagement_id,
            "root_urls": ["http://www.example.test/"],
        },
    )
    store = client.app.state.store
    engagement = store.get_engagement(engagement_id)
    asset_id = store.list_assets(engagement_id)[0].asset_id
    run_id = f"host-terminal-materialize-{uuid4().hex[:8]}"
    store.create_host_run(
        HostRunRecord(
            run_id=run_id,
            engagement_id=engagement_id,
            handoff=PentestHandoff(
                handoff_id=f"handoff-{uuid4().hex[:8]}",
                source_package_id="pkg-terminal-materialize",
                target=PentestTarget(asset_id=asset_id, host="www.example.test"),
                approved_asset_ids=(asset_id,),
                scope_snapshot=engagement.scope_snapshot,
                run_isolation=RunIsolation(
                    run_namespace=run_id,
                    evidence_namespace="evidence-terminal-materialize",
                    approval_queue_id="approval-terminal-materialize",
                ),
            ),
            status=HostRunStatus.BUDGET_EXHAUSTED,
        ),
        actor="operator",
    )

    response = client.post(
        f"/engagements/{engagement_id}/host-runs/{run_id}/agent-framework:materialize",
        json={"actor_id": "operator", "reason": "verify terminal run cannot be re-armed"},
    )

    # Legacy Host-stage materialization is retired for every run, including a
    # terminal one. The route is now physically absent, so FastAPI correctly
    # reports 404/405 instead of retaining a compatibility endpoint just to say
    # that the old execution model is gone.
    assert response.status_code in {404, 405, 410}, response.text
    if response.status_code == 410:
        assert "legacy_host_stage_execution_retired" in response.text
    assert store.get_host_run(engagement_id, run_id).status is HostRunStatus.BUDGET_EXHAUSTED
    assert (
        open_tasks_for_run(
            engagement_id=engagement_id,
            events=store.list_events(engagement_id),
            host_run_id=run_id,
        )
        == ()
    )
    runtime = client.get(
        f"/engagements/{engagement_id}/agent-runtime?lightweight=1"
    ).json()
    assert not [
        task
        for task in runtime["tasks"]
        if task["metadata"].get("source") == "derived_projection"
        and task["status"]
        in {"planned", "ready", "running", "waiting_user", "waiting_agent", "deferred", "blocked"}
    ]


def test_a_settled_engagement_rejects_unbound_work() -> None:
    """I-B at engagement scope: after the settle, unbound work may not grow.

    r21's board went from a clean settle to 169 open tasks because the retries
    carry no ``host_run_id`` and every write path ignored the settled state.
    """

    from fastapi.testclient import TestClient

    from netsec_control_plane import create_app

    client = TestClient(create_app())
    engagement_id = f"eng-settled-{uuid4().hex[:8]}"
    client.post("/engagements", json={"engagement_id": engagement_id, "root_domains": ["example.test"]})
    store = client.app.state.store
    store.append_event(
        engagement_id,
        event_type="agent_runtime.worker_pool_configured",
        actor="embedded_agent_worker",
        payload={
            "schema_version": "netsec.agent_runtime_worker_pool/1",
            "policy": {
                "enabled": False,
                "paused": False,
                "notes": "Settled automatically. Enable the pool again to continue.",
            },
            "reason": "engagement completed: every Host run is terminal",
        },
    )

    response = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks",
        json={
            "agent_role": "host_pentest",
            "title": "unbound work after the settle",
            "objective": "Must be refused: the engagement is settled.",
            "worker_kind": "host_pentest",
            "actor_id": "operator",
        },
    )

    assert response.status_code >= 400, response.text
    assert "settled" in response.text


def test_the_task_api_refuses_work_for_a_terminal_host_run() -> None:
    """I-B wiring: the HTTP write path asks the same guard."""

    from fastapi.testclient import TestClient

    from netsec_control_plane import create_app

    client = TestClient(create_app())
    engagement_id = f"eng-terminal-api-{uuid4().hex[:8]}"
    client.post("/engagements", json={"engagement_id": engagement_id, "root_domains": ["example.test"]})
    store = client.app.state.store
    engagement = store.get_engagement(engagement_id)
    namespace = f"host-terminal-api-{uuid4().hex[:8]}"
    handoff = PentestHandoff(
        handoff_id=f"handoff-{uuid4().hex[:8]}",
        source_package_id="pkg-terminal-api",
        target=PentestTarget(asset_id="asset-1", host="www.example.test"),
        approved_asset_ids=("asset-1",),
        scope_snapshot=engagement.scope_snapshot,
        run_isolation=RunIsolation(
            run_namespace=namespace,
            evidence_namespace="evidence-terminal-api",
            approval_queue_id="approval-terminal-api",
        ),
    )
    store.create_host_run(
        HostRunRecord(
            run_id=namespace,
            engagement_id=engagement_id,
            handoff=handoff,
            status=HostRunStatus.SUCCEEDED,
        ),
        actor="operator",
    )

    response = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks",
        json={
            "agent_role": "host_pentest",
            "title": "work for a finished run",
            "objective": "Must be refused: the run is terminal.",
            "worker_kind": "host_pentest",
            "host_run_id": namespace,
            "actor_id": "operator",
        },
    )

    assert response.status_code >= 400, response.text
