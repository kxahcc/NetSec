"""Cancelling and restoring a project -- the whole engagement, not one conversation.

The decision itself is an event (see ``engagement_lifecycle``).  Cancelling also has to
*stop* things: every conversation of the project is paused, so nothing is left running
under a project the operator has stopped.  Restoring clears the decision and leaves the
conversations paused -- the operator presses continue where they want work to resume,
rather than a restore quietly spending budget again.
"""

from __future__ import annotations
from __future__ import annotations
from .event_emitter import emit_control_plane_event

from collections.abc import Callable
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from .agent_interrupts import signal_agent_task_interrupt
from .engagement_lifecycle import (
    CANCELLED_EVENT,
    RESTORED_EVENT,
    engagement_cancelled,
    lifecycle_reading,
)

_CANCELLABLE_HOST_RUN_STATUSES = frozenset({"prepared", "queued", "running", "paused"})
_TERMINAL_RUNTIME_TASK_STATUSES = frozenset({"completed", "failed", "cancelled"})


class EngagementLifecycleRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="operator", min_length=1, max_length=120)
    reason: str = Field(default="", max_length=600)


def register_engagement_lifecycle_routes(
    app: Any,
    *,
    active_store: Any,
    active_host_scheduler: Any,
    current_engagement_agent_runtime: Any,
    runtime_session_by_id: Any,
    runtime_session_tasks: Any,
    pause_session_core: Any,
    invalidate_engagements_view: Callable[[], None],
) -> None:
    def _pause_every_session(engagement_id: str, *, actor_id: str, reason: str) -> tuple[str, ...]:
        """Stop every conversation of the project, and say which ones were stopped."""

        snapshot = current_engagement_agent_runtime(engagement_id)
        paused: list[str] = []
        for session in tuple(getattr(snapshot, "sessions", ()) or ()):
            session_id = str(getattr(session, "session_id", "") or "")
            if not session_id:
                continue
            try:
                pause_session_core(
                    active_store=active_store,
                    current_engagement_agent_runtime=current_engagement_agent_runtime,
                    runtime_session_by_id=runtime_session_by_id,
                    runtime_session_tasks=runtime_session_tasks,
                    engagement_id=engagement_id,
                    session_id=session_id,
                    actor_id=actor_id,
                    reason=reason,
                )
            except Exception:  # noqa: BLE001 - one session must not leave the project half-stopped
                continue
            paused.append(session_id)
        return tuple(paused)

    def _cancel_host_runs(
        engagement_id: str,
        *,
        actor_id: str,
        reason: str,
    ) -> tuple[list[str], list[str]]:
        """Terminate every Host run that can still consume work.

        Terminal runs keep their original outcome; rewriting a failed or
        budget-exhausted run to cancelled would destroy the audit reading the
        operator already has.
        """

        cancelled: list[str] = []
        failed: list[str] = []
        for record in tuple(active_store.list_host_runs(engagement_id)):
            if str(record.status.value) not in _CANCELLABLE_HOST_RUN_STATUSES:
                continue
            try:
                updated = active_host_scheduler.cancel_host_run(
                    engagement_id,
                    record.run_id,
                    actor=actor_id,
                    reason=reason,
                    terminate_process=True,
                )
                cancelled.append(updated.run_id)
            except Exception:  # noqa: BLE001 - cancellation is still authoritative for tasks
                failed.append(record.run_id)
        return cancelled, failed

    def _cancel_runtime_tasks(
        engagement_id: str,
        *,
        actor_id: str,
        reason: str,
    ) -> tuple[str, ...]:
        """Cancel every non-terminal runtime identity under this project.

        This includes run agents, proof-loop nodes, retry successors and
        unbound lanes. A project cancellation is not a pause: no worker may
        later claim a durable row that the operator believed was stopped.
        """

        snapshot = current_engagement_agent_runtime(engagement_id)
        cancelled: list[str] = []
        for task in tuple(snapshot.tasks):
            if str(task.status) in _TERMINAL_RUNTIME_TASK_STATUSES:
                continue
            signal_agent_task_interrupt(engagement_id, task.task_id, reason=reason)
            emit_control_plane_event(active_store,
                engagement_id,
                event_type="agent_runtime.task_updated",
                actor=actor_id,
                run_id=task.host_run_id,
                mission_id=task.mission_id,
                conversation_id=task.conversation_id,
                graph_run_id=task.graph_run_id,
                payload={
                    "task_id": task.task_id,
                    "update": {
                        "status": "cancelled",
                        "next_action": "engagement_cancelled",
                        "blockers": ["engagement_cancelled"],
                        "metadata": {
                            "cancellation_reason": reason,
                            "cancelled_by_engagement_lifecycle": True,
                        },
                    },
                },
            )
            cancelled.append(task.task_id)
        return tuple(cancelled)

    # The action sits under a sub-path on purpose: a bare `/engagements/{id}:cancel` is
    # matched by `GET /engagements/{engagement_id}` first (the id greedily swallows
    # `:cancel`), so the request never reaches this handler.
    @app.post("/engagements/{engagement_id}/lifecycle:cancel", include_in_schema=False)
    def cancel_engagement(
        engagement_id: str,
        request: EngagementLifecycleRequest,
    ) -> dict[str, Any]:
        active_store.get_engagement(engagement_id)
        already = engagement_cancelled(active_store.list_events(engagement_id))
        paused: tuple[str, ...] = ()
        cancelled_host_run_ids: list[str] = []
        host_run_cancel_failures: list[str] = []
        cancelled_task_ids: tuple[str, ...] = ()
        if not already:
            paused = _pause_every_session(
                engagement_id,
                actor_id=request.actor_id,
                reason=request.reason or "project cancelled",
            )
        # The cleanup is idempotent. Existing cancelled projects may still hold
        # durable ready rows created by older control-plane versions; repeating
        # the operator action must be able to retire those rows.
        cancelled_host_run_ids, host_run_cancel_failures = _cancel_host_runs(
            engagement_id,
            actor_id=request.actor_id,
            reason=request.reason or "project cancelled",
        )
        cancelled_task_ids = _cancel_runtime_tasks(
            engagement_id,
            actor_id=request.actor_id,
            reason=request.reason or "project cancelled",
        )
        if not already:
            emit_control_plane_event(active_store,
                engagement_id,
                event_type=CANCELLED_EVENT,
                actor=request.actor_id,
                payload={
                    "schema_version": "netsec.engagement_lifecycle/1",
                    "decision": "cancelled",
                    "reason": request.reason,
                    "paused_session_ids": list(paused),
                    "cancelled_host_run_ids": cancelled_host_run_ids,
                    "cancelled_task_ids": list(cancelled_task_ids),
                    "host_run_cancel_failures": host_run_cancel_failures,
                },
            )
            # The project list is served from a short-lived view cache; a decision about the
            # whole project is exactly the kind of change that must not wait for it to
            # expire, or the console shows the old state next to the new button.
            invalidate_engagements_view()
        # Cancelling an already-cancelled project is not an error: the answer says so and
        # names what is true now, instead of failing and leaving the caller guessing.
        return {
            "engagement_id": engagement_id,
            "already_cancelled": already,
            "paused_session_ids": list(paused),
            "cancelled_host_run_ids": cancelled_host_run_ids,
            "cancelled_task_ids": list(cancelled_task_ids),
            "host_run_cancel_failures": host_run_cancel_failures,
            "lifecycle": lifecycle_reading(active_store.list_events(engagement_id)),
        }

    @app.post("/engagements/{engagement_id}/lifecycle:restore", include_in_schema=False)
    def restore_engagement(
        engagement_id: str,
        request: EngagementLifecycleRequest,
    ) -> dict[str, Any]:
        active_store.get_engagement(engagement_id)
        was_cancelled = engagement_cancelled(active_store.list_events(engagement_id))
        if was_cancelled:
            emit_control_plane_event(active_store,
                engagement_id,
                event_type=RESTORED_EVENT,
                actor=request.actor_id,
                payload={
                    "schema_version": "netsec.engagement_lifecycle/1",
                    "decision": "restored",
                    "reason": request.reason,
                },
            )
            invalidate_engagements_view()
        return {
            "engagement_id": engagement_id,
            "was_cancelled": was_cancelled,
            # Restoring does not resume anything: the conversations stay paused so the
            # operator chooses where work starts again.
            "resumed_session_ids": [],
            "lifecycle": lifecycle_reading(active_store.list_events(engagement_id)),
        }
