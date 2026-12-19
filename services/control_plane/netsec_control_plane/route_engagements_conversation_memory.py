from __future__ import annotations
from __future__ import annotations
from .event_emitter import emit_control_plane_event

from typing import Any
from fastapi import Query
from netsec_v2_contracts import (
    ContractViolation,
)
from .conversation_memory import (
    ConversationMemoryAnnotateRequest,
    ConversationMemoryMutationResponse,
    ConversationMemoryQuery,
    ConversationMemorySnapshot,
    annotation_from_request,
)
from .app_models import (
    ConversationMemoryCorrectRequest,
    ConversationMemoryMergeRequest,
)




def register_engagement_conversation_memory_routes(
    app: Any,
    *,
    _memory_item_or_raise: Any,
    active_store: Any,
    current_engagement_conversation_memory: Any,
) -> None:
    @app.get("/engagements/{engagement_id}/conversation-memory", response_model=ConversationMemorySnapshot)
    def get_engagement_conversation_memory(engagement_id: str) -> ConversationMemorySnapshot:
        return current_engagement_conversation_memory(engagement_id)
    @app.post("/engagements/{engagement_id}/conversation-memory:query", response_model=ConversationMemorySnapshot)
    def query_engagement_conversation_memory(
        engagement_id: str,
        request: ConversationMemoryQuery,
    ) -> ConversationMemorySnapshot:
        return current_engagement_conversation_memory(engagement_id, request)
    @app.post(
        "/engagements/{engagement_id}/conversation-memory:annotate",
        response_model=ConversationMemoryMutationResponse,
    )
    def annotate_engagement_conversation_memory(
        engagement_id: str,
        request: ConversationMemoryAnnotateRequest,
    ) -> ConversationMemoryMutationResponse:
        before = current_engagement_conversation_memory(
            engagement_id,
            ConversationMemoryQuery(max_items=200, include_deferred=True),
        )
        source = next(
            (
                item
                for item in before.items
                if item.memory_id == request.source_memory_id or item.source_event_id == request.source_event_id
            ),
            None,
        )
        if source is None:
            raise ContractViolation("unknown conversation memory item for this engagement")
        normalized_request = request.model_copy(
            update={
                "source_memory_id": source.memory_id,
                "source_event_id": source.source_event_id,
            }
        )
        annotation = annotation_from_request(
            engagement_id=engagement_id,
            request=normalized_request,
            mission_id=source.mission_id,
            conversation_id=source.conversation_id,
            graph_run_id=source.graph_run_id,
        )
        event = emit_control_plane_event(active_store,
            engagement_id,
            event_type="conversation_memory.annotated",
            actor=request.actor_id,
            mission_id=source.mission_id or None,
            conversation_id=source.conversation_id or None,
            graph_run_id=source.graph_run_id or None,
            payload={
                "annotation": annotation.model_dump(mode="json"),
                "source_memory_id": source.memory_id,
                "source_event_id": source.source_event_id,
                "label": request.label,
            },
        )
        return ConversationMemoryMutationResponse(
            engagement_id=engagement_id,
            annotation=annotation,
            event=event,
            snapshot=current_engagement_conversation_memory(
                engagement_id,
                ConversationMemoryQuery(
                    mission_id=source.mission_id,
                    conversation_id=source.conversation_id,
                    graph_run_id=source.graph_run_id,
                    max_items=32,
                    include_deferred=True,
                ),
            ),
        )
    @app.delete("/engagements/{engagement_id}/conversation-memory/{memory_id}")
    def delete_conversation_memory_item(
        engagement_id: str,
        memory_id: str,
        actor_id: str = Query(default="operator", min_length=1, max_length=120),
        reason: str = Query(default="delete memory item from Web UI", max_length=800),
    ) -> dict[str, Any]:
        source = _memory_item_or_raise(engagement_id, memory_id)
        event = emit_control_plane_event(active_store,
            engagement_id,
            event_type="conversation_memory.deleted",
            actor=actor_id,
            mission_id=source.mission_id or None,
            conversation_id=source.conversation_id or None,
            graph_run_id=source.graph_run_id or None,
            payload={
                "schema_version": "netsec.conversation_memory_ops/1",
                "memory_id": memory_id,
                "source_event_id": source.source_event_id,
                "reason": reason,
            },
        )
        return {
            "memory_id": memory_id,
            "deleted": True,
            "event": event.model_dump(mode="json"),
            "snapshot": current_engagement_conversation_memory(
                engagement_id,
                ConversationMemoryQuery(max_items=200, include_deferred=True),
            ).model_dump(mode="json"),
        }
    @app.post("/engagements/{engagement_id}/conversation-memory/{memory_id}:merge")
    def merge_conversation_memory_items(
        engagement_id: str,
        memory_id: str,
        request: ConversationMemoryMergeRequest,
    ) -> dict[str, Any]:
        target = _memory_item_or_raise(engagement_id, memory_id)
        for source_id in request.source_memory_ids:
            _memory_item_or_raise(engagement_id, source_id)
        event = emit_control_plane_event(active_store,
            engagement_id,
            event_type="conversation_memory.merged",
            actor=request.actor_id,
            mission_id=target.mission_id or None,
            conversation_id=target.conversation_id or None,
            graph_run_id=target.graph_run_id or None,
            payload={
                "schema_version": "netsec.conversation_memory_ops/1",
                "target_memory_id": memory_id,
                "source_memory_ids": list(request.source_memory_ids),
                "reason": request.reason,
            },
        )
        return {
            "memory_id": memory_id,
            "merged": True,
            "event": event.model_dump(mode="json"),
            "snapshot": current_engagement_conversation_memory(
                engagement_id,
                ConversationMemoryQuery(max_items=200, include_deferred=True),
            ).model_dump(mode="json"),
        }
    @app.post("/engagements/{engagement_id}/conversation-memory/{memory_id}:correct")
    def correct_conversation_memory_item(
        engagement_id: str,
        memory_id: str,
        request: ConversationMemoryCorrectRequest,
    ) -> dict[str, Any]:
        target = _memory_item_or_raise(engagement_id, memory_id)
        event = emit_control_plane_event(active_store,
            engagement_id,
            event_type="conversation_memory.corrected",
            actor=request.actor_id,
            mission_id=target.mission_id or None,
            conversation_id=target.conversation_id or None,
            graph_run_id=target.graph_run_id or None,
            payload={
                "schema_version": "netsec.conversation_memory_ops/1",
                "memory_id": memory_id,
                "corrected_summary": request.corrected_summary,
                "reason": request.reason,
            },
        )
        return {
            "memory_id": memory_id,
            "corrected": True,
            "event": event.model_dump(mode="json"),
            "snapshot": current_engagement_conversation_memory(
                engagement_id,
                ConversationMemoryQuery(max_items=200, include_deferred=True),
            ).model_dump(mode="json"),
        }
