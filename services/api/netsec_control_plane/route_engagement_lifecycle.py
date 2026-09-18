"""Cancelling and restoring a project -- the whole engagement, not one conversation.

The decision itself is an event (see ``engagement_lifecycle``).  Cancelling also has to
*stop* things: every conversation of the project is paused, so nothing is left running
under a project the operator has stopped.  Restoring clears the decision and leaves the
conversations paused -- the operator presses continue where they want work to resume,
rather than a restore quietly spending budget again.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from .engagement_lifecycle import (
    CANCELLED_EVENT,
    RESTORED_EVENT,
    engagement_cancelled,
    lifecycle_reading,
)


class EngagementLifecycleRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="operator", min_length=1, max_length=120)
    reason: str = Field(default="", max_length=600)


def register_engagement_lifecycle_routes(
    app: Any,
    *,
    active_store: Any,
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
        if not already:
            paused = _pause_every_session(
                engagement_id,
                actor_id=request.actor_id,
                reason=request.reason or "project cancelled",
            )
            active_store.append_event(
                engagement_id,
                event_type=CANCELLED_EVENT,
                actor=request.actor_id,
                payload={
                    "schema_version": "netsec.engagement_lifecycle/1",
                    "decision": "cancelled",
                    "reason": request.reason,
                    "paused_session_ids": list(paused),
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
            active_store.append_event(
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
