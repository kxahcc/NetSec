from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from typing import Any
from fastapi import Query, Request
from .agent_conversations import (
    AgentConversationListResponse,
    build_agent_conversation_summaries_from_projection,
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
    ) -> AgentConversationListResponse:
        owner, _is_admin = _tenant_owner_from_request(request)
        # Fixed-key TTL cache, mirroring /engagements.  Keying on the store
        # mutation version made every poll during an active run rebuild all
        # Engagement projections; the Web sidebar polls this route, so the
        # rebuild cost was paid continuously.  Archive/branch/restore
        # mutations invalidate this cache explicitly.
        cache_key = f"conversations:{owner or 'system'}"
        if not include_archived:
            cached = conversations_view_cache.get(cache_key)
            if cached is not None:
                return cached
        records = active_store.list_engagements(owner_user_id=owner)

        def _conversation_summaries(record: Any) -> tuple[Any, ...]:
            return build_agent_conversation_summaries_from_projection(
                projection=current_mission_projection(record.engagement_id),
                include_archived=include_archived,
            )

        with ThreadPoolExecutor(max_workers=max(1, min(8, len(records) or 1))) as pool:
            per_engagement = tuple(pool.map(_conversation_summaries, records))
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
        if not include_archived:
            conversations_view_cache.set(cache_key, result)
        return result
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
