"""Record project cancellation/restoration decisions.

Execution lifecycle belongs to Runtime V3 runs and is controlled through their explicit
pause/resume/cancel endpoints.  Engagement lifecycle is only the product-level decision
event and must not mutate a second task or host state machine.
"""

from __future__ import annotations
from .event_emitter import emit_control_plane_event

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
    invalidate_engagements_view: Callable[[], None],
) -> None:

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
        if not already:
            emit_control_plane_event(active_store,
                engagement_id,
                event_type=CANCELLED_EVENT,
                actor=request.actor_id,
                payload={
                    "schema_version": "netsec.engagement_lifecycle/1",
                    "decision": "cancelled",
                    "reason": request.reason,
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
