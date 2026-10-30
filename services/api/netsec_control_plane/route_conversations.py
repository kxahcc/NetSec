from __future__ import annotations
from __future__ import annotations
from .event_emitter import emit_control_plane_event

from fastapi import Query
from starlette.exceptions import HTTPException as StarletteHTTPException
from netsec_v2_contracts import (
    ContractViolation,
)
from .missions import (
    ActionRequestListResponse,
    ConversationTimelineResponse,
    conversation_timeline,
)

from typing import Any
from .app_models import (
    AgentRuntimeSessionControlRequest,
    AgentRuntimeSessionMutationResponse,
    ConversationRestoreResponse,
)



def register_conversations_routes(
    app: Any,
    *,
    active_store: Any,
    conversations_view_cache: Any,
    current_mission_projection: Any,
    current_mission_projection_with_events: Any,
    fork_engagement_agent_runtime_session: Any,
    locate_conversation: Any,
    missions_view_cache: Any,
) -> None:
    @app.get("/conversations/{conversation_id}/timeline", response_model=ConversationTimelineResponse)
    def get_conversation_timeline(conversation_id: str) -> ConversationTimelineResponse:
        engagement_id, _conversation, projection = locate_conversation(conversation_id)
        return conversation_timeline(
            projection=projection,
            conversation_id=conversation_id,
            events=active_store.list_recent_events(engagement_id, limit=600),
        )
    @app.get(
        "/engagements/{engagement_id}/conversations/{conversation_id}/timeline",
        response_model=ConversationTimelineResponse,
    )
    def get_engagement_conversation_timeline(
        engagement_id: str,
        conversation_id: str,
    ) -> ConversationTimelineResponse:
        """Read a Conversation timeline from an already-known Engagement."""
        projection, events = current_mission_projection_with_events(engagement_id)
        conversation = next(
            (item for item in projection.conversations if item.conversation_id == conversation_id),
            None,
        )
        if conversation is None:
            raise ValueError(f"unknown conversation {conversation_id} in engagement {engagement_id}")
        return conversation_timeline(
            projection=projection,
            conversation_id=conversation_id,
            events=events,
        )
    @app.get(
        "/engagements/{engagement_id}/conversations/{conversation_id}/action-requests",
        response_model=ActionRequestListResponse,
    )
    def list_engagement_conversation_action_requests(
        engagement_id: str,
        conversation_id: str,
    ) -> ActionRequestListResponse:
        projection = current_mission_projection(engagement_id)
        if not any(item.conversation_id == conversation_id for item in projection.conversations):
            # A session may have been archived or its projection evicted while
            # the Web still holds the conversation id.  Return an empty list
            # instead of a 500 so stale conversation pages degrade gracefully.
            return ActionRequestListResponse(action_requests=(), pending_count=0)
        requests = tuple(item for item in projection.action_requests if item.conversation_id == conversation_id)
        return ActionRequestListResponse(
            action_requests=requests,
            pending_count=sum(1 for item in requests if item.status.value in {"proposed", "waiting_user", "failed"}),
        )
    @app.delete("/conversations/{conversation_id}")
    def archive_product_conversation(
        conversation_id: str,
        actor_id: str = Query(default="operator", min_length=1, max_length=120),
        reason: str = Query(default="archive conversation from Web UI", max_length=800),
    ) -> dict[str, object]:
        try:
            engagement_id, conversation, projection = locate_conversation(conversation_id)
        except ValueError as exc:
            # An unknown conversation is "not found", not a server defect: answering 500
            # made the console's fork button look broken for a stale id.
            raise StarletteHTTPException(status_code=404, detail=str(exc)) from exc
        graph_run = next(
            (
                item
                for item in projection.graph_runs
                if item.conversation_id == conversation_id
                and item.graph_run_id == (conversation.active_graph_run_id or item.graph_run_id)
            ),
            None,
        )
        conversations_view_cache.invalidate()
        missions_view_cache.invalidate()
        event = emit_control_plane_event(active_store,
            engagement_id,
            event_type="conversation.archived",
            actor=actor_id,
            run_id=graph_run.host_run_id if graph_run is not None else None,
            mission_id=conversation.mission_id,
            conversation_id=conversation.conversation_id,
            graph_run_id=conversation.active_graph_run_id,
            payload={
                "schema_version": "netsec.conversation_archive/1",
                "conversation_id": conversation.conversation_id,
                "session_id": conversation.runtime_session_id,
                "reason": reason,
            },
        )
        updated_projection = current_mission_projection(engagement_id)
        updated = next(item for item in updated_projection.conversations if item.conversation_id == conversation_id)
        return {
            "engagement_id": engagement_id,
            "conversation_id": conversation_id,
            "archived": updated.archived,
            "conversation": updated.model_dump(mode="json"),
            "event": event.model_dump(mode="json"),
        }
    @app.post("/conversations/{conversation_id}:rename", response_model=ConversationRestoreResponse)
    def rename_product_conversation(
        conversation_id: str,
        title: str = Query(min_length=1, max_length=200),
        actor_id: str = Query(default="operator", min_length=1, max_length=120),
    ) -> ConversationRestoreResponse:
        engagement_id, conversation, _projection = locate_conversation(conversation_id)
        if not title.strip():
            raise ContractViolation("conversation title must not be empty")
        mission_row = next(
            (item for item in _projection.missions if item.mission_id == conversation.mission_id),
            None,
        )
        mission_type = str(getattr(mission_row, "mission_type", "") or "")
        expected_prefix = "ASM" if mission_type == "web_asset" else "Host" if mission_type == "host_pentest" else ""
        normalized_title = title.strip()
        if expected_prefix and not normalized_title.startswith(f"{expected_prefix} \u00b7 "):
            raise ContractViolation(
                f"conversation title must keep its type prefix '{expected_prefix} \u00b7 ' (e.g. '{expected_prefix} \u00b7 <name>')"
            )
        conversations_view_cache.invalidate()
        missions_view_cache.invalidate()
        emit_control_plane_event(active_store,
            engagement_id,
            event_type="conversation.renamed",
            actor=actor_id,
            mission_id=conversation.mission_id,
            conversation_id=conversation.conversation_id,
            payload={
                "schema_version": "netsec.conversation_rename/1",
                "conversation_id": conversation.conversation_id,
                "mission_id": conversation.mission_id,
                "title": title.strip(),
                "actor_id": actor_id,
                "reason": "operator renamed conversation from Web UI",
            },
        )
        emit_control_plane_event(active_store,
            engagement_id,
            event_type="mission.renamed",
            actor=actor_id,
            mission_id=conversation.mission_id,
            conversation_id=conversation.conversation_id,
            payload={
                "schema_version": "netsec.mission_rename/1",
                "mission_id": conversation.mission_id,
                "title": title.strip(),
                "actor_id": actor_id,
                "reason": "operator renamed conversation from Web UI",
            },
        )
        return ConversationRestoreResponse(
            conversation_id=conversation.conversation_id,
            engagement_id=engagement_id,
            restored=True,
        )
    @app.post("/conversations/{conversation_id}:restore", response_model=ConversationRestoreResponse)
    def restore_product_conversation(
        conversation_id: str,
        actor_id: str = Query(default="operator", min_length=1, max_length=120),
        reason: str = Query(default="restore conversation from Web UI", max_length=800),
    ) -> ConversationRestoreResponse:
        engagement_id, conversation, projection = locate_conversation(conversation_id)
        graph_run = next(
            (
                item
                for item in projection.graph_runs
                if item.conversation_id == conversation_id
                and item.graph_run_id == (conversation.active_graph_run_id or item.graph_run_id)
            ),
            None,
        )
        conversations_view_cache.invalidate()
        missions_view_cache.invalidate()
        emit_control_plane_event(active_store,
            engagement_id,
            event_type="conversation.restored",
            actor=actor_id,
            run_id=graph_run.host_run_id if graph_run is not None else None,
            mission_id=conversation.mission_id,
            conversation_id=conversation.conversation_id,
            graph_run_id=conversation.active_graph_run_id,
            payload={
                "schema_version": "netsec.conversation_restore/1",
                "conversation_id": conversation.conversation_id,
                "session_id": conversation.runtime_session_id,
                "reason": reason,
            },
        )
        return ConversationRestoreResponse(
            conversation_id=conversation_id,
            engagement_id=engagement_id,
            restored=True,
        )
    @app.get("/conversations/{conversation_id}/action-requests", response_model=ActionRequestListResponse)
    def list_conversation_action_requests(conversation_id: str) -> ActionRequestListResponse:
        _engagement_id, _conversation, projection = locate_conversation(conversation_id)
        requests = tuple(
            item for item in projection.action_requests if item.conversation_id == conversation_id
        )
        return ActionRequestListResponse(
            action_requests=requests,
            pending_count=sum(1 for item in requests if item.status.value in {"proposed", "waiting_user", "failed"}),
        )
    @app.post(
        "/conversations/{conversation_id}:fork",
        response_model=AgentRuntimeSessionMutationResponse,
    )
    def fork_product_conversation(
        conversation_id: str,
        request: AgentRuntimeSessionControlRequest,
    ) -> AgentRuntimeSessionMutationResponse:
        """Fork a user-visible conversation from its durable graph checkpoint.

        Runtime worker tasks have their own retry/resume branching API.  This
        product endpoint deliberately resolves Conversation -> Graph Run ->
        durable checkpoint first so a Web UI fork cannot silently degrade into
        a copy of an internal task.
        """

        try:
            engagement_id, conversation, projection = locate_conversation(conversation_id)
        except ValueError as exc:
            # An unknown conversation is "not found", not a server defect.  This is the call
            # the fork route actually makes; the first patch landed on the archive route's
            # copy of the same line, so the 500 survived a deploy and a restart.
            raise StarletteHTTPException(status_code=404, detail=str(exc)) from exc
        graph_run = next(
            (
                item
                for item in projection.graph_runs
                if item.conversation_id == conversation_id
                and item.graph_run_id == (conversation.active_graph_run_id or item.graph_run_id)
            ),
            None,
        )
        if graph_run is None:
            raise ContractViolation(f"conversation {conversation_id} has no LangGraph run to fork")
        if graph_run.backend != "langgraph" or not graph_run.checkpoint_durable:
            raise ContractViolation(
                f"conversation {conversation_id} does not have a durable LangGraph checkpoint; "
                "install/configure the SQLite or PostgreSQL LangGraph checkpointer before forking"
            )
        checkpoint_id = request.checkpoint_id or graph_run.checkpoint_id or ""
        if not checkpoint_id:
            raise ContractViolation(f"conversation {conversation_id} has no durable checkpoint to fork")
        if not conversation.runtime_session_id:
            raise ContractViolation(f"conversation {conversation_id} has no runtime session to branch")
        result = fork_engagement_agent_runtime_session(
            engagement_id,
            conversation.runtime_session_id,
            request.model_copy(update={"checkpoint_id": checkpoint_id}),
        )
        # A fork adds a conversation to the product catalogs; the list caches
        # are fixed-key TTL caches, so the new branch must invalidate them or
        # the operator keeps seeing the pre-fork sidebar.
        conversations_view_cache.invalidate()
        missions_view_cache.invalidate()
        return result
