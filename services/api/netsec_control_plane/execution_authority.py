from __future__ import annotations

from collections.abc import Callable
from contextlib import AbstractContextManager
from datetime import datetime, timezone
from typing import Any

from netsec_v2_contracts import ContractViolation, HostRunStatus

from .agent_runtime import (
    AgentRuntimeMutationResponse,
    AgentRuntimeTask,
    AgentRuntimeTaskCancelRequest,
    AgentRuntimeTaskClaimRequest,
    AgentRuntimeTaskClaimResponse,
    AgentRuntimeTaskHeartbeatRequest,
    AgentRuntimeTaskLeaseRequest,
    AgentRuntimeTaskReleaseRequest,
    claimable_task_from_snapshot,
    task_with_heartbeat,
    task_with_lease,
    task_with_release,
)
from .agent_interrupts import signal_agent_task_interrupt
from .agent_task_contract import is_retired_execution_task
from .engagement_lifecycle import engagement_cancelled
from .event_emitter import emit_control_plane_event


class AgentExecutionAuthority:
    """The single execution-authority gate over the durable Agent runtime.

    HTTP routes must not sign, renew, release, or select leases themselves.
    This adapter centralizes claim, lease, cancel and ExecutionCore boundary
    checks without introducing a second workflow runtime.
    """

    def __init__(
        self,
        *,
        store: Any,
        snapshot_provider: Callable[..., Any],
        claim_lock: Callable[[str], AbstractContextManager[Any]],
        record_claim_miss: Callable[..., Any],
        claimed_task_with_coverage_guidance: Callable[..., Any],
        execution_core_registry: Any | None = None,
    ) -> None:
        self.store = store
        self.snapshot_provider = snapshot_provider
        self.claim_lock = claim_lock
        self.record_claim_miss = record_claim_miss
        self.claimed_task_with_coverage_guidance = claimed_task_with_coverage_guidance
        self.execution_core_registry = execution_core_registry

    def _snapshot(self, engagement_id: str, *, force_refresh: bool = False) -> Any:
        snapshot = (
            self.snapshot_provider(engagement_id, force_refresh=True)
            if force_refresh
            else self.snapshot_provider(engagement_id)
        )
        # The event projection is authoritative for lifecycle transitions that
        # deliberately clear a lease (for example superseding a source task on
        # retry).  The durable lease table is an audit/history store and may
        # still contain the released row; only an active lease is a repair for a
        # live task that the projection missed.
        leases = {
            task_id: lease
            for task_id, lease in self.store.list_runtime_leases(
                engagement_id
            ).items()
            if lease.status == "active"
        }
        if not leases:
            return snapshot
        tasks = tuple(
            task.model_copy(update={"lease": leases[task.task_id]})
            if task.task_id in leases
            else task
            for task in snapshot.tasks
        )
        return snapshot.model_copy(update={"tasks": tasks})

    def _task_by_id(self, engagement_id: str, task_id: str) -> AgentRuntimeTask:
        snapshot = self._snapshot(engagement_id)
        task = next((item for item in snapshot.tasks if item.task_id == task_id), None)
        if task is None:
            raise ContractViolation(f"unknown agent runtime task {task_id}")
        return task

    @staticmethod
    def _require_writable(task: AgentRuntimeTask) -> None:
        if task.status in {"completed", "failed", "cancelled"}:
            raise ContractViolation(
                f"task_{task.status}: worker writes are closed for this runtime task"
            )

    def _execution_core_status(self, task: AgentRuntimeTask) -> dict[str, Any] | None:
        run_id = str(task.host_run_id or "")
        if not run_id or self.execution_core_registry is None:
            return None
        return self.execution_core_registry.status(run_id)

    @staticmethod
    def _require_core_claimable(
        task: AgentRuntimeTask,
        core_status: dict[str, Any] | None,
    ) -> None:
        if core_status is None:
            return
        if bool(core_status.get("active")):
            raise ContractViolation(
                f"execution core {task.host_run_id!r} already has an active runner"
            )
        if bool(core_status.get("cancelled")):
            raise ContractViolation(
                f"execution core {task.host_run_id!r} is cancelled: "
                f"{core_status.get('cancellation_reason') or 'execution_cancelled'}"
            )

    @staticmethod
    def _require_core_allows_worker_write(
        core_status: dict[str, Any] | None,
    ) -> None:
        if core_status is not None and bool(core_status.get("cancelled")):
            raise ContractViolation(
                "execution_core_cancelled: worker writes are closed for this Host run"
            )

    @staticmethod
    def _require_host_run_agent_checkpoint(task: AgentRuntimeTask) -> str:
        metadata = task.metadata if isinstance(task.metadata, dict) else {}
        if not bool(metadata.get("target_agent_task") or metadata.get("host_stage_run_agent")):
            return ""
        # The persistent target loop persists its own typed state through the
        # target-loop checkpoint route.  It does not need a pre-existing legacy
        # ExecutionCore checkpoint before its first initialize/agent_turn call;
        # requiring one here deadlocked every newly handed-off Host session
        # before the worker could even create that checkpoint.
        if (
            bool(metadata.get("host_target_loop"))
            or str(metadata.get("agent_loop") or "")
            == "host_target_session_v1"
        ):
            return ""
        checkpoint_id = str(metadata.get("checkpoint_id") or "").strip()
        if not checkpoint_id:
            raise ContractViolation(
                "host_stage_run_agent_requires_execution_core_checkpoint: "
                "the task board may not drive a Host run-agent before LangGraph "
                "syncs a durable checkpoint"
            )
        return checkpoint_id

    @staticmethod
    def _normalize_checkpoint_id(value: str) -> str:
        normalized = str(value or "").strip()
        if normalized.startswith("langgraph://checkpoint/"):
            normalized = normalized.removeprefix("langgraph://checkpoint/")
        return normalized.strip("/")

    def _reconcile_host_run_agent_checkpoint(
        self,
        engagement_id: str,
        task: AgentRuntimeTask,
        *,
        core_checkpoint_id: str,
        actor_id: str,
    ) -> AgentRuntimeTask:
        """Refresh a stale task projection from the owning ExecutionCore.

        The execution core owns graph checkpoints.  The task board is a
        materialized handshake and can briefly carry the checkpoint from the
        previous graph pass when a pass completes and re-arms its worker.  A
        hard mismatch rejection leaves a permanently ready task that every worker
        claim rejects, so the authoritative core id is written back before the
        lease instead of allowing the projection to deadlock the run.
        """

        metadata = dict(task.metadata) if isinstance(task.metadata, dict) else {}
        previous = str(metadata.get("checkpoint_id") or "").strip()
        metadata.update(
            {
                "checkpoint_id": core_checkpoint_id,
                "checkpoint_refs": [f"langgraph://checkpoint/{core_checkpoint_id}"],
                "checkpoint_reconciled_from": previous,
                "checkpoint_reconciled_at": datetime.now(timezone.utc).isoformat(),
            }
        )
        reconciled = task.model_copy(update={"metadata": metadata})
        emit_control_plane_event(
            self.store,
            engagement_id,
            event_type="agent_runtime.task_updated",
            actor=actor_id,
            run_id=task.host_run_id,
            mission_id=task.mission_id or None,
            conversation_id=task.conversation_id or None,
            graph_run_id=task.graph_run_id or None,
            payload={
                "authority": "execution_core_checkpoint_reconcile",
                "task_id": task.task_id,
                "previous_checkpoint_id": previous,
                "update": {
                    "status": task.status,
                    "metadata": {
                        "checkpoint_id": core_checkpoint_id,
                        "checkpoint_refs": [f"langgraph://checkpoint/{core_checkpoint_id}"],
                        "checkpoint_reconciled_from": previous,
                    },
                },
            },
        )
        return reconciled

    def claim_next(
        self,
        engagement_id: str,
        request: AgentRuntimeTaskClaimRequest,
    ) -> AgentRuntimeTaskClaimResponse:
        if engagement_cancelled(self.store.list_events(engagement_id)):
            raise ContractViolation(
                "engagement_cancelled: this project is cancelled; restore it before "
                "creating or claiming work"
            )
        with self.claim_lock(engagement_id):
            snapshot = self._snapshot(engagement_id, force_refresh=True)
            terminal_host_run_ids = frozenset(
                record.run_id
                for record in self.store.list_host_runs(engagement_id)
                if record.status.value
                in {"succeeded", "budget_exhausted", "failed", "cancelled"}
            )
            unstarted_host_run_ids = frozenset(
                record.run_id
                for record in self.store.list_host_runs(engagement_id)
                if record.status.value == "prepared" and not record.execution_requested
            )
            task, skipped_task_ids, reason = claimable_task_from_snapshot(
                snapshot,
                request,
                terminal_host_run_ids=terminal_host_run_ids,
                unstarted_host_run_ids=unstarted_host_run_ids,
            )
            if task is None:
                self.record_claim_miss(
                    self.store,
                    engagement_id,
                    request=request,
                    snapshot=snapshot,
                    skipped_task_ids=skipped_task_ids,
                    reason=reason,
                )
                return AgentRuntimeTaskClaimResponse(
                    engagement_id=engagement_id,
                    claimed=False,
                    skipped_task_ids=skipped_task_ids,
                    reason=reason,
                    snapshot=snapshot,
                )
            if is_retired_execution_task(task):
                raise ContractViolation(
                    "retired_host_stage_task_cannot_be_claimed: "
                    "only target_agent_task work may acquire a Host execution lease"
                )
            core_status = self._execution_core_status(task)
            self._require_core_claimable(task, core_status)
            checkpoint_id = self._require_host_run_agent_checkpoint(task)
            checkpoint_verified = False
            if checkpoint_id and core_status is not None:
                core_checkpoint_id = self.execution_core_registry.checkpoint_id(
                    str(task.host_run_id or "")
                )
                if (
                    not core_checkpoint_id
                    or self._normalize_checkpoint_id(core_checkpoint_id)
                    != self._normalize_checkpoint_id(checkpoint_id)
                ):
                    if not core_checkpoint_id:
                        raise ContractViolation(
                            "host_stage_run_agent_requires_execution_core_checkpoint: "
                            "the owning ExecutionCore has no durable checkpoint"
                        )
                    task = self._reconcile_host_run_agent_checkpoint(
                        engagement_id,
                        task,
                        core_checkpoint_id=str(core_checkpoint_id),
                        actor_id=request.actor_id,
                    )
                    checkpoint_id = str(core_checkpoint_id)
                checkpoint_verified = True
            leased_task = task_with_lease(
                task,
                AgentRuntimeTaskLeaseRequest(
                    worker_id=request.worker_id or task.worker_kind,
                    holder_id=request.holder_id,
                    ttl_seconds=request.ttl_seconds,
                    actor_id=request.actor_id,
                    note=request.note,
                ),
            )
            leased_task = self.claimed_task_with_coverage_guidance(
                self.store, engagement_id, leased_task
            )
            if leased_task.lease is None:
                raise ContractViolation("runtime lease construction returned no lease")
            self.store.persist_runtime_lease(
                engagement_id,
                leased_task.task_id,
                leased_task.lease,
            )
            event = emit_control_plane_event(
                self.store,
                engagement_id,
                event_type="agent_runtime.task_leased",
                actor=request.actor_id,
                run_id=leased_task.host_run_id,
                payload={
                    "task_id": task.task_id,
                    "lease": leased_task.lease.model_dump(mode="json") if leased_task.lease else None,
                    "worker_id": request.worker_id or task.worker_kind,
                    "holder_id": request.holder_id,
                    "note": request.note,
                    "claim_next": True,
                    "execution_core": core_status,
                    "execution_core_checkpoint_id": checkpoint_id,
                    "execution_core_checkpoint_verified": checkpoint_verified,
                    "claim_criteria": {
                        "agent_role": request.agent_role,
                        "worker_kind": request.worker_kind,
                        "execution_owner": request.execution_owner,
                        "target_asset_ids": list(request.target_asset_ids),
                        "host_run_id": request.host_run_id,
                        "include_planned": request.include_planned,
                        "include_waiting_user": request.include_waiting_user,
                    },
                },
            )
        return AgentRuntimeTaskClaimResponse(
            engagement_id=engagement_id,
            claimed=True,
            task=leased_task,
            event=event,
            skipped_task_ids=skipped_task_ids,
            reason=reason,
            snapshot=self._snapshot(engagement_id),
        )

    def lease(
        self,
        engagement_id: str,
        task_id: str,
        request: AgentRuntimeTaskLeaseRequest,
    ) -> AgentRuntimeMutationResponse:
        with self.claim_lock(engagement_id):
            return self._lease_locked(engagement_id, task_id, request)

    def _lease_locked(
        self,
        engagement_id: str,
        task_id: str,
        request: AgentRuntimeTaskLeaseRequest,
    ) -> AgentRuntimeMutationResponse:
        task = self._task_by_id(engagement_id, task_id)
        self._require_core_allows_worker_write(self._execution_core_status(task))
        if task.status in {"completed", "failed", "cancelled"}:
            raise ContractViolation("completed, failed, or cancelled tasks cannot be leased")
        current_lease = task.lease
        if (
            current_lease is not None
            and current_lease.status == "active"
            and current_lease.expires_at > datetime.now(timezone.utc)
        ):
            raise ContractViolation(f"task {task_id} already has an active lease")
        leased_task = task_with_lease(task, request)
        if leased_task.lease is None:
            raise ContractViolation("runtime lease construction returned no lease")
        self.store.persist_runtime_lease(
            engagement_id,
            task_id,
            leased_task.lease,
        )
        event = emit_control_plane_event(
            self.store,
            engagement_id,
            event_type="agent_runtime.task_leased",
            actor=request.actor_id,
            payload={
                "task_id": task_id,
                "lease": leased_task.lease.model_dump(mode="json") if leased_task.lease else None,
                "worker_id": request.worker_id or task.worker_kind,
                "holder_id": request.holder_id,
                "note": request.note,
            },
        )
        return AgentRuntimeMutationResponse(
            engagement_id=engagement_id,
            task=leased_task,
            event=event,
            snapshot=self._snapshot(engagement_id),
        )

    def heartbeat(
        self,
        engagement_id: str,
        task_id: str,
        request: AgentRuntimeTaskHeartbeatRequest,
    ) -> AgentRuntimeMutationResponse:
        with self.claim_lock(engagement_id):
            return self._heartbeat_locked(engagement_id, task_id, request)

    def _heartbeat_locked(
        self,
        engagement_id: str,
        task_id: str,
        request: AgentRuntimeTaskHeartbeatRequest,
    ) -> AgentRuntimeMutationResponse:
        task = self._task_by_id(engagement_id, task_id)
        self._require_core_allows_worker_write(self._execution_core_status(task))
        self._require_writable(task)
        if task.lease is None:
            raise ContractViolation(f"task {task_id} has no active lease to heartbeat")
        if request.lease_id and request.lease_id != task.lease.lease_id:
            raise ContractViolation(f"task {task_id} lease id does not match")
        if task.lease.status != "active":
            raise ContractViolation(f"task {task_id} lease is not active")
        if task.lease.expires_at <= datetime.now(timezone.utc):
            raise ContractViolation(f"task {task_id} lease already expired")
        updated_task = task_with_heartbeat(task, request)
        if updated_task.lease is None:
            raise ContractViolation("runtime heartbeat returned no lease")
        self.store.persist_runtime_lease(
            engagement_id,
            task_id,
            updated_task.lease,
        )
        event = emit_control_plane_event(
            self.store,
            engagement_id,
            event_type="agent_runtime.task_heartbeat",
            actor=request.actor_id,
            payload={
                "task_id": task_id,
                "lease": updated_task.lease.model_dump(mode="json") if updated_task.lease else None,
                "message": request.message,
            },
        )
        return AgentRuntimeMutationResponse(
            engagement_id=engagement_id,
            task=updated_task,
            event=event,
            snapshot=self._snapshot(engagement_id),
        )

    def release(
        self,
        engagement_id: str,
        task_id: str,
        request: AgentRuntimeTaskReleaseRequest,
    ) -> AgentRuntimeMutationResponse:
        with self.claim_lock(engagement_id):
            return self._release_locked(engagement_id, task_id, request)

    def _release_locked(
        self,
        engagement_id: str,
        task_id: str,
        request: AgentRuntimeTaskReleaseRequest,
    ) -> AgentRuntimeMutationResponse:
        task = self._task_by_id(engagement_id, task_id)
        self._require_core_allows_worker_write(self._execution_core_status(task))
        if task.lease is not None and request.lease_id and request.lease_id != task.lease.lease_id:
            raise ContractViolation(f"task {task_id} lease id does not match")
        released_task = task_with_release(task, request)
        if released_task.lease is not None:
            self.store.persist_runtime_lease(
                engagement_id,
                task_id,
                released_task.lease,
            )
        event = emit_control_plane_event(
            self.store,
            engagement_id,
            event_type="agent_runtime.task_released",
            actor=request.actor_id,
            payload={
                "task_id": task_id,
                "status": released_task.status,
                "lease": released_task.lease.model_dump(mode="json") if released_task.lease else None,
                "reason": request.reason,
                "metadata": request.metadata,
            },
        )
        return AgentRuntimeMutationResponse(
            engagement_id=engagement_id,
            task=released_task,
            event=event,
            snapshot=self._snapshot(engagement_id),
        )

    def cancel(
        self,
        engagement_id: str,
        task_id: str,
        request: AgentRuntimeTaskCancelRequest,
    ) -> AgentRuntimeMutationResponse:
        with self.claim_lock(engagement_id):
            return self._cancel_locked(engagement_id, task_id, request)

    def _cancel_locked(
        self,
        engagement_id: str,
        task_id: str,
        request: AgentRuntimeTaskCancelRequest,
    ) -> AgentRuntimeMutationResponse:
        task = self._task_by_id(engagement_id, task_id)
        if task.status in {"completed", "cancelled"}:
            raise ContractViolation(f"task {task_id} is already terminal: {task.status}")
        core_status = self._execution_core_status(task)
        if core_status is not None and not bool(core_status.get("cancelled")):
            self.execution_core_registry.cancel(
                str(task.host_run_id or ""),
                reason=request.reason or "operator cancelled runtime task",
            )
        signal_agent_task_interrupt(
            engagement_id,
            task_id,
            reason=request.reason or "operator cancelled runtime task",
        )
        cancelled_task = task_with_release(
            task,
            AgentRuntimeTaskReleaseRequest(
                lease_id=task.lease.lease_id if task.lease else "",
                status="cancelled",
                actor_id=request.actor_id,
                reason=request.reason,
                metadata={
                    **request.metadata,
                    "cancelled_by_operator": True,
                    "cancel_requested_at": datetime.now(timezone.utc).isoformat(),
                },
            ),
        )
        if cancelled_task.lease is not None:
            self.store.persist_runtime_lease(
                engagement_id,
                task_id,
                cancelled_task.lease,
            )
        update_event = emit_control_plane_event(
            self.store,
            engagement_id,
            event_type="agent_runtime.task_updated",
            actor=request.actor_id,
            run_id=cancelled_task.host_run_id,
            mission_id=cancelled_task.mission_id,
            conversation_id=cancelled_task.conversation_id,
            graph_run_id=cancelled_task.graph_run_id,
            payload={
                "task_id": task_id,
                "update": {
                    "status": "cancelled",
                    "next_action": "task_cancelled",
                    "blockers": ["task_cancelled"],
                    "metadata": {
                        **request.metadata,
                        "cancelled_by_operator": True,
                        "cancellation_reason": request.reason,
                    },
                },
            },
        )
        emit_control_plane_event(
            self.store,
            engagement_id,
            event_type="agent_runtime.task_released",
            actor=request.actor_id,
            run_id=cancelled_task.host_run_id,
            payload={
                "task_id": task_id,
                "status": cancelled_task.status,
                "lease": cancelled_task.lease.model_dump(mode="json") if cancelled_task.lease else None,
                "reason": request.reason,
                "metadata": {
                    **request.metadata,
                    "cancelled_by_operator": True,
                },
            },
        )
        if cancelled_task.host_run_id and bool(
            (cancelled_task.metadata or {}).get("host_target_loop")
        ):
            try:
                host_run = self.store.get_host_run(
                    engagement_id,
                    str(cancelled_task.host_run_id),
                )
                raw_status = getattr(host_run, "status", "")
                status = str(getattr(raw_status, "value", raw_status) or "").lower()
                if status not in {"completed", "succeeded", "failed", "cancelled"}:
                    now = datetime.now(timezone.utc)
                    self.store.update_host_run(
                        host_run.model_copy(
                            update={
                                "status": HostRunStatus.CANCELLED,
                                "last_message": (
                                    f"Host Mission cancelled by {request.actor_id}: "
                                    f"{request.reason or 'operator cancelled Host target task'}"
                                ),
                                "completed_at": now,
                                "updated_at": now,
                            }
                        ),
                        actor=request.actor_id,
                        event_type="host_run.cancelled",
                        payload={
                            "reason": request.reason
                            or "operator cancelled Host target task",
                            "previous_status": status,
                            "source": "agent_runtime_task_cancel",
                        },
                    )
            except Exception as exc:  # noqa: BLE001 - the task cancellation remains authoritative.
                emit_control_plane_event(
                    self.store,
                    engagement_id,
                    event_type="agent_runtime.task_cancellation_reconciliation_failed",
                    actor=request.actor_id,
                    run_id=cancelled_task.host_run_id,
                    payload={
                        "task_id": task_id,
                        "error_type": type(exc).__name__,
                        "error": str(exc)[:800],
                    },
                )
        return AgentRuntimeMutationResponse(
            engagement_id=engagement_id,
            task=cancelled_task,
            event=update_event,
            snapshot=self._snapshot(engagement_id),
        )
