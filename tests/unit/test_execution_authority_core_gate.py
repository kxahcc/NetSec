from __future__ import annotations

import sys
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Iterator

import pytest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane.agent_runtime import (  # noqa: E402
    AgentRuntimeContextWindow,
    AgentRuntimeSnapshot,
    AgentRuntimeTask,
    AgentRuntimeTaskCancelRequest,
    AgentRuntimeTaskClaimRequest,
    AgentRuntimeTaskHeartbeatRequest,
    AgentRuntimeTaskReleaseRequest,
)
from netsec_control_plane.engagements import EngagementCreateRequest  # noqa: E402
from netsec_control_plane.execution_authority import AgentExecutionAuthority  # noqa: E402
from netsec_control_plane.store import InMemoryControlPlaneStore  # noqa: E402
from netsec_v2_contracts import ContractViolation  # noqa: E402


class FakeExecutionCoreRegistry:
    def __init__(
        self,
        status: dict[str, Any] | None,
        *,
        checkpoint_id: str = "",
    ) -> None:
        self.status_value = status
        self.checkpoint_id_value = checkpoint_id
        self.cancelled: list[tuple[str, str]] = []

    def status(self, run_id: str) -> dict[str, Any] | None:
        return self.status_value

    def checkpoint_id(self, run_id: str, *, thread_id: str | None = None) -> str:
        return self.checkpoint_id_value

    def cancel(self, run_id: str, reason: str = "execution_cancelled") -> bool:
        self.cancelled.append((run_id, reason))
        if self.status_value is not None:
            self.status_value = {
                **self.status_value,
                "cancelled": True,
                "cancellation_reason": reason,
            }
        return True


@contextmanager
def _claim_lock(_engagement_id: str) -> Iterator[None]:
    yield


def _task(engagement_id: str) -> AgentRuntimeTask:
    return AgentRuntimeTask(
        task_id="task-core-gate",
        engagement_id=engagement_id,
        agent_role="host_pentest",
        title="Core gate worker",
        objective="Exercise ExecutionCore ownership.",
        status="ready",
        phase="host_pentest_running",
        worker_kind="host_pentest",
        host_run_id="run-core-gate",
    )


def _snapshot(engagement_id: str, task: AgentRuntimeTask) -> AgentRuntimeSnapshot:
    return AgentRuntimeSnapshot(
        engagement_id=engagement_id,
        current_phase="host_pentest_running",
        current_task_id=task.task_id,
        tasks=(task,),
        context_window=AgentRuntimeContextWindow(strategy="test"),
    )


def _authority(
    store: InMemoryControlPlaneStore,
    snapshot: AgentRuntimeSnapshot,
    registry: FakeExecutionCoreRegistry,
) -> AgentExecutionAuthority:
    return AgentExecutionAuthority(
        store=store,
        snapshot_provider=lambda _engagement_id, **_kwargs: snapshot,
        claim_lock=_claim_lock,
        record_claim_miss=lambda *_args, **_kwargs: None,
        claimed_task_with_coverage_guidance=lambda _store, _engagement_id, task: task,
        execution_core_registry=registry,
    )


def _claim_request() -> AgentRuntimeTaskClaimRequest:
    return AgentRuntimeTaskClaimRequest(
        host_run_id="run-core-gate",
        execution_owner="agent_worker",
        worker_id="core-gate-worker",
        holder_id="core-gate-holder",
        actor_id="agent_worker",
    )


@pytest.mark.parametrize(
    ("active", "cancelled"),
    [(True, False), (False, True)],
)
def test_claim_is_rejected_while_core_is_active_or_cancelled(
    active: bool,
    cancelled: bool,
) -> None:
    store = InMemoryControlPlaneStore()
    engagement = store.create_engagement(
        EngagementCreateRequest(engagement_id="eng-core-gate", root_domains=("example.test",))
    )
    task = _task(engagement.engagement_id)
    registry = FakeExecutionCoreRegistry(
        {
            "run_id": "run-core-gate",
            "active": active,
            "cancelled": cancelled,
            "cancellation_reason": "operator cancelled",
        }
    )
    authority = _authority(store, _snapshot(engagement.engagement_id, task), registry)

    with pytest.raises(ContractViolation):
        authority.claim_next(engagement.engagement_id, _claim_request())


def test_cancelling_persistent_host_task_cancels_its_host_run(monkeypatch) -> None:
    store = InMemoryControlPlaneStore()
    engagement = store.create_engagement(
        EngagementCreateRequest(
            engagement_id="eng-host-task-cancel",
            root_domains=("example.test",),
        )
    )
    task = _task(engagement.engagement_id).model_copy(
        update={"metadata": {"host_target_loop": True}}
    )
    updates: list[Any] = []
    host_run = SimpleNamespace(
        status=SimpleNamespace(value="running"),
        model_copy=lambda *, update: SimpleNamespace(**update),
    )
    monkeypatch.setattr(
        store,
        "get_host_run",
        lambda _engagement_id, _run_id: host_run,
    )
    monkeypatch.setattr(
        store,
        "update_host_run",
        lambda updated, **_kwargs: updates.append(updated) or updated,
    )
    authority = _authority(
        store,
        _snapshot(engagement.engagement_id, task),
        FakeExecutionCoreRegistry(None),
    )

    result = authority.cancel(
        engagement.engagement_id,
        task.task_id,
        AgentRuntimeTaskCancelRequest(
            actor_id="operator",
            reason="operator stopped target branch",
        ),
    )

    assert result.task.status == "cancelled"
    assert len(updates) == 1
    assert updates[0].status.value == "cancelled"


def test_claim_records_inactive_core_status() -> None:
    store = InMemoryControlPlaneStore()
    engagement = store.create_engagement(
        EngagementCreateRequest(engagement_id="eng-core-gate", root_domains=("example.test",))
    )
    task = _task(engagement.engagement_id)
    registry = FakeExecutionCoreRegistry(
        {
            "run_id": "run-core-gate",
            "active": False,
            "cancelled": False,
            "cancellation_reason": "",
        }
    )
    authority = _authority(store, _snapshot(engagement.engagement_id, task), registry)

    response = authority.claim_next(engagement.engagement_id, _claim_request())

    assert response.claimed is True
    assert response.task is not None
    assert response.task.lease is not None
    assert response.task.lease.status == "active"
    assert response.event is not None
    assert response.event.payload["execution_core"]["run_id"] == "run-core-gate"
    assert response.event.payload["execution_core"]["active"] is False


def test_retired_host_stage_task_cannot_acquire_a_lease() -> None:
    store = InMemoryControlPlaneStore()
    engagement = store.create_engagement(
        EngagementCreateRequest(engagement_id="eng-retired-host-stage", root_domains=("example.test",))
    )
    task = _task(engagement.engagement_id).model_copy(
        update={
            "task_id": "host_stage.retired",
            "metadata": {
                "host_stage_run_agent": True,
                "host_stage_node": "l3_safe_validation",
            },
        }
    )
    authority = _authority(
        store,
        _snapshot(engagement.engagement_id, task),
        FakeExecutionCoreRegistry(None),
    )

    response = authority.claim_next(engagement.engagement_id, _claim_request())

    assert response.claimed is False
    assert response.task is None
    assert task.task_id not in {
        item.task_id for item in response.snapshot.tasks if item.lease is not None
    }


def test_task_cancel_cancels_the_owning_execution_core() -> None:
    store = InMemoryControlPlaneStore()
    engagement = store.create_engagement(
        EngagementCreateRequest(engagement_id="eng-core-gate", root_domains=("example.test",))
    )
    task = _task(engagement.engagement_id)
    registry = FakeExecutionCoreRegistry(
        {
            "run_id": "run-core-gate",
            "active": False,
            "cancelled": False,
            "cancellation_reason": "",
        }
    )
    authority = _authority(store, _snapshot(engagement.engagement_id, task), registry)

    response = authority.cancel(
        engagement.engagement_id,
        task.task_id,
        AgentRuntimeTaskCancelRequest(
            actor_id="operator",
            reason="operator cancelled core-gated task",
        ),
    )

    assert response.task.status == "cancelled"
    assert registry.cancelled == [("run-core-gate", "operator cancelled core-gated task")]


def test_host_run_agent_claim_requires_durable_checkpoint() -> None:
    store = InMemoryControlPlaneStore()
    engagement = store.create_engagement(
        EngagementCreateRequest(engagement_id="eng-core-gate", root_domains=("example.test",))
    )
    task = _task(engagement.engagement_id).model_copy(
        update={
            "metadata": {
                "target_agent_task": True,
                "target_phase": "validate",
            }
        }
    )
    registry = FakeExecutionCoreRegistry(None)
    authority = _authority(store, _snapshot(engagement.engagement_id, task), registry)

    with pytest.raises(ContractViolation, match="requires_execution_core_checkpoint"):
        authority.claim_next(engagement.engagement_id, _claim_request())


def test_persistent_target_loop_can_claim_before_its_first_checkpoint() -> None:
    store = InMemoryControlPlaneStore()
    engagement = store.create_engagement(
        EngagementCreateRequest(engagement_id="eng-target-loop-claim", root_domains=("example.test",))
    )
    task = _task(engagement.engagement_id).model_copy(
        update={
            "metadata": {
                "target_agent_task": True,
                "target_phase": "validate",
                "host_target_loop": True,
                "agent_loop": "host_target_session_v1",
            }
        }
    )
    registry = FakeExecutionCoreRegistry(None)
    authority = _authority(store, _snapshot(engagement.engagement_id, task), registry)

    response = authority.claim_next(engagement.engagement_id, _claim_request())

    assert response.claimed is True
    assert response.task is not None
    assert response.task.lease is not None
    durable_lease = store.load_runtime_lease(engagement.engagement_id, task.task_id)
    assert durable_lease is not None
    assert durable_lease.lease_id == response.task.lease.lease_id
    assert response.snapshot.tasks[0].lease is not None
    assert response.snapshot.tasks[0].lease.lease_id == durable_lease.lease_id
    assert response.event is not None
    assert response.event.payload["execution_core_checkpoint_id"] == ""


def test_host_run_agent_claim_records_durable_checkpoint() -> None:
    store = InMemoryControlPlaneStore()
    engagement = store.create_engagement(
        EngagementCreateRequest(engagement_id="eng-core-gate", root_domains=("example.test",))
    )
    task = _task(engagement.engagement_id).model_copy(
        update={
            "metadata": {
                "target_agent_task": True,
                "target_phase": "validate",
                "checkpoint_id": "checkpoint-core-gate",
            }
        }
    )
    registry = FakeExecutionCoreRegistry(None)
    authority = _authority(store, _snapshot(engagement.engagement_id, task), registry)

    response = authority.claim_next(engagement.engagement_id, _claim_request())

    assert response.claimed is True
    assert response.event is not None
    assert response.event.payload["execution_core_checkpoint_id"] == "checkpoint-core-gate"


def test_host_run_agent_checkpoint_is_reconciled_from_owning_core() -> None:
    store = InMemoryControlPlaneStore()
    engagement = store.create_engagement(
        EngagementCreateRequest(engagement_id="eng-core-gate", root_domains=("example.test",))
    )
    task = _task(engagement.engagement_id).model_copy(
        update={
            "metadata": {
                "target_agent_task": True,
                "target_phase": "validate",
                "checkpoint_id": "checkpoint-stale",
            }
        }
    )
    registry = FakeExecutionCoreRegistry(
        {
            "run_id": "run-core-gate",
            "active": False,
            "cancelled": False,
            "cancellation_reason": "",
        },
        checkpoint_id="checkpoint-owning-core",
    )
    authority = _authority(store, _snapshot(engagement.engagement_id, task), registry)

    response = authority.claim_next(engagement.engagement_id, _claim_request())

    assert response.claimed is True
    assert response.task is not None
    assert response.task.metadata["checkpoint_id"] == "checkpoint-owning-core"
    assert response.task.metadata["checkpoint_reconciled_from"] == "checkpoint-stale"
    assert response.event is not None
    assert response.event.payload["execution_core_checkpoint_id"] == "checkpoint-owning-core"
    assert response.event.payload["execution_core_checkpoint_verified"] is True


def test_host_run_agent_checkpoint_match_is_audited() -> None:
    store = InMemoryControlPlaneStore()
    engagement = store.create_engagement(
        EngagementCreateRequest(engagement_id="eng-core-gate", root_domains=("example.test",))
    )
    task = _task(engagement.engagement_id).model_copy(
        update={
            "metadata": {
                "target_agent_task": True,
                "target_phase": "validate",
                "checkpoint_id": "langgraph://checkpoint/checkpoint-owning-core",
            }
        }
    )
    registry = FakeExecutionCoreRegistry(
        {
            "run_id": "run-core-gate",
            "active": False,
            "cancelled": False,
            "cancellation_reason": "",
        },
        checkpoint_id="checkpoint-owning-core",
    )
    authority = _authority(store, _snapshot(engagement.engagement_id, task), registry)

    response = authority.claim_next(engagement.engagement_id, _claim_request())

    assert response.claimed is True
    assert response.event is not None
    assert response.event.payload["execution_core_checkpoint_verified"] is True


def test_durable_lease_is_authoritative_for_heartbeat_and_release() -> None:
    store = InMemoryControlPlaneStore()
    engagement = store.create_engagement(
        EngagementCreateRequest(engagement_id="eng-lease-lifecycle", root_domains=("example.test",))
    )
    task = _task(engagement.engagement_id).model_copy(
        update={
            "metadata": {
                "target_agent_task": True,
                "target_phase": "validate",
                "host_target_loop": True,
                "agent_loop": "host_target_session_v1",
            }
        }
    )
    authority = _authority(
        store,
        _snapshot(engagement.engagement_id, task),
        FakeExecutionCoreRegistry(None),
    )
    claimed = authority.claim_next(engagement.engagement_id, _claim_request())
    assert claimed.task is not None
    assert claimed.task.lease is not None

    heartbeat = authority.heartbeat(
        engagement.engagement_id,
        task.task_id,
        AgentRuntimeTaskHeartbeatRequest(
            lease_id=claimed.task.lease.lease_id,
            holder_id="core-gate-holder",
            actor_id="agent_worker",
        ),
    )
    persisted = store.load_runtime_lease(engagement.engagement_id, task.task_id)
    assert persisted is not None
    assert persisted.heartbeat_count == 1
    assert heartbeat.task.lease is not None
    assert heartbeat.task.lease.heartbeat_count == 1

    released = authority.release(
        engagement.engagement_id,
        task.task_id,
        AgentRuntimeTaskReleaseRequest(
            lease_id=claimed.task.lease.lease_id,
            status="ready",
            actor_id="agent_worker",
            reason="unit test release",
        ),
    )
    persisted = store.load_runtime_lease(engagement.engagement_id, task.task_id)
    assert persisted is not None
    assert persisted.status == "released"
    assert released.task.status == "ready"


def test_sqlite_naive_persisted_lease_can_be_heartbeated() -> None:
    store = InMemoryControlPlaneStore()
    engagement = store.create_engagement(
        EngagementCreateRequest(engagement_id="eng-naive-heartbeat", root_domains=("example.test",))
    )
    task = _task(engagement.engagement_id).model_copy(
        update={
            "metadata": {
                "target_agent_task": True,
                "target_phase": "validate",
                "host_target_loop": True,
                "agent_loop": "host_target_session_v1",
            }
        }
    )
    authority = _authority(
        store,
        _snapshot(engagement.engagement_id, task),
        FakeExecutionCoreRegistry(None),
    )
    claimed = authority.claim_next(engagement.engagement_id, _claim_request())
    assert claimed.task is not None
    assert claimed.task.lease is not None
    lease = claimed.task.lease.model_copy(
        update={
            "acquired_at": claimed.task.lease.acquired_at.replace(tzinfo=None),
            "heartbeat_at": claimed.task.lease.heartbeat_at.replace(tzinfo=None),
            "expires_at": claimed.task.lease.expires_at.replace(tzinfo=None),
        }
    )
    store.persist_runtime_lease(engagement.engagement_id, task.task_id, lease)

    heartbeat = authority.heartbeat(
        engagement.engagement_id,
        task.task_id,
        AgentRuntimeTaskHeartbeatRequest(
            lease_id=lease.lease_id,
            holder_id="core-gate-holder",
            actor_id="agent_worker",
        ),
    )

    assert heartbeat.task.lease is not None
    assert heartbeat.task.lease.heartbeat_count == 1


def test_active_durable_lease_prevents_a_second_claim() -> None:
    store = InMemoryControlPlaneStore()
    engagement = store.create_engagement(
        EngagementCreateRequest(engagement_id="eng-lease-takeover", root_domains=("example.test",))
    )
    task = _task(engagement.engagement_id).model_copy(
        update={
            "metadata": {
                "target_agent_task": True,
                "target_phase": "validate",
                "host_target_loop": True,
                "agent_loop": "host_target_session_v1",
            }
        }
    )
    authority = _authority(
        store,
        _snapshot(engagement.engagement_id, task),
        FakeExecutionCoreRegistry(None),
    )
    first = authority.claim_next(engagement.engagement_id, _claim_request())
    assert first.task is not None

    second = authority.claim_next(engagement.engagement_id, _claim_request())
    assert second.claimed is False
    assert task.task_id in second.skipped_task_ids
