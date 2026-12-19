from __future__ import annotations

import time

from typing import Any
from fastapi import Query, Request
from .agent_conversations import (
    AgentConversationListResponse,
    build_agent_conversation_summaries_from_lightweight_missions,
    build_agent_conversation_summaries_from_projection,
)
from .app_helpers import engagement_fanout_map, time_list_projection
from .missions import (
    LIGHTWEIGHT_MISSION_EVENT_TYPES,
    build_lightweight_mission_list,
)
# NOTE: no names from the wildcard imports are used by this module.




def register_agent_conversations_routes(
    app: Any,
    *,
    _tenant_owner_from_request: Any,
    active_store: Any,
    conversations_view_cache: Any,
    current_mission_projection: Any,
) -> None:
    @app.get("/agent-conversations", response_model=AgentConversationListResponse)
    def list_agent_conversations(
        request: Request,
        include_archived: bool = Query(default=False),
        lightweight: bool = Query(default=False),
    ) -> AgentConversationListResponse:
        owner, _is_admin = _tenant_owner_from_request(request)
        # Fixed-key TTL cache, mirroring /engagements.  Keying on the store
        # mutation version made every poll during an active run rebuild all
        # Engagement projections; the Web sidebar polls this route, so the
        # rebuild cost was paid continuously.  Archive/branch/restore
        # mutations invalidate this cache explicitly.
        cache_key = (
            f"conversations:{owner or 'system'}:"
            f"{'lightweight' if lightweight and not include_archived else 'full'}"
        )
        def _build_conversation_list() -> AgentConversationListResponse:
            projection_started = time.monotonic()
            records = active_store.list_engagements(owner_user_id=owner)

            if lightweight and not include_archived:
                events_by_engagement: dict[str, tuple[Any, ...]] = {}
                lightweight_events = (
                    *active_store.list_events_by_types_globally(
                        LIGHTWEIGHT_MISSION_EVENT_TYPES
                    ),
                    *active_store.list_latest_events_by_type_globally(
                        "agent_framework.graph_run"
                    ),
                )
                for event in lightweight_events:
                    events_by_engagement.setdefault(event.engagement_id, ())
                    events_by_engagement[event.engagement_id] = (
                        *events_by_engagement[event.engagement_id],
                        event,
                    )
                host_runs_by_engagement: dict[str, tuple[Any, ...]] = {}
                for host_run in active_store.list_host_runs_globally():
                    host_runs_by_engagement.setdefault(host_run.engagement_id, ())
                    host_runs_by_engagement[host_run.engagement_id] = (
                        *host_runs_by_engagement[host_run.engagement_id],
                        host_run,
                    )
                missions = tuple(
                    mission
                    for record in records
                    for mission in build_lightweight_mission_list(
                        engagement=record,
                        host_runs=host_runs_by_engagement.get(
                            record.engagement_id,
                            (),
                        ),
                        events=events_by_engagement.get(record.engagement_id, ()),
                    )
                )
                conversations = (
                    build_agent_conversation_summaries_from_lightweight_missions(
                        missions
                    )
                )
                result = AgentConversationListResponse(
                    conversations=conversations
                )
                time_list_projection(
                    "agent_conversations",
                    projection_started,
                    detail=(
                        f"lightweight=1 engagements={len(records)} "
                        f"conversations={len(result.conversations)}"
                    ),
                )
                return result

            def _conversation_summaries(record: Any) -> tuple[Any, ...]:
                return build_agent_conversation_summaries_from_projection(
                    projection=current_mission_projection(record.engagement_id),
                    include_archived=include_archived,
                )

            per_engagement = engagement_fanout_map(_conversation_summaries, records)
            conversations = [item for group in per_engagement for item in group]
            result = AgentConversationListResponse(
                conversations=tuple(
                    sorted(
                        conversations,
                        key=lambda item: (item.updated_at, item.created_at),
                        reverse=True,
                    )
                )
            )
            time_list_projection(
                "agent_conversations",
                projection_started,
                detail=f"engagements={len(records)} conversations={len(result.conversations)}",
            )
            return result

        # Same reading as /engagements: ~15s across 27 projects, polled by the sidebar.  The
        # archived variant stays uncached (it is not on the polling path).
        if include_archived:
            return _build_conversation_list()
        return conversations_view_cache.serve(cache_key, _build_conversation_list)
    @app.get(
        "/engagements/{engagement_id}/agent-conversations",
        response_model=AgentConversationListResponse,
    )
    def list_engagement_agent_conversations(
        engagement_id: str,
        include_archived: bool = Query(default=False),
    ) -> AgentConversationListResponse:
        active_store.get_engagement(engagement_id)
        return AgentConversationListResponse(
            conversations=build_agent_conversation_summaries_from_projection(
                projection=current_mission_projection(engagement_id),
                include_archived=include_archived,
            )
        )
