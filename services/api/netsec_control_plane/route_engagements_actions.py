from __future__ import annotations
from __future__ import annotations
from .event_emitter import emit_control_plane_event

from fastapi import Query
from netsec_v2_contracts import (
    ContractViolation,
)
from .action_governance import (
    ActionClassification,
    ActionClassifyRequest,
    ActionListResponse,
    ActionMutationResponse,
    ActionRegisterRequest,
    ActionRollbackRequest,
    classify_action,
)

from typing import Any
# NOTE: no names from the wildcard imports are used by this module.



def register_engagement_action_routes(
    app: Any,
    *,
    active_action_governance_store: Any,
    active_store: Any,
) -> None:
    @app.post(
        "/engagements/{engagement_id}/actions:classify",
        response_model=ActionClassification,
    )
    def classify_action_request(
        engagement_id: str,
        request: ActionClassifyRequest,
    ) -> ActionClassification:
        active_store.get_engagement(engagement_id)
        return classify_action(request.tool_id, request.arguments)
    @app.post(
        "/engagements/{engagement_id}/actions:register",
        response_model=ActionMutationResponse,
    )
    def register_action(
        engagement_id: str,
        request: ActionRegisterRequest,
    ) -> ActionMutationResponse:
        active_store.get_engagement(engagement_id)
        action = active_action_governance_store.register(engagement_id, request)
        emit_control_plane_event(active_store,
            engagement_id,
            event_type="action_governance.registered",
            actor=request.actor_id,
            payload={
                "schema_version": "netsec.action_governance_event/1",
                "action_id": action.action_id,
                "tool_id": action.tool_id,
                "category": action.category,
                "destructive_score": action.destructive_score,
                "requires_gate": action.requires_gate,
                "compensation_hint": action.compensation_hint,
            },
        )
        return ActionMutationResponse(
            engagement_id=engagement_id,
            action=action.model_dump(mode="json"),
        )
    @app.get("/engagements/{engagement_id}/actions", response_model=ActionListResponse)
    def list_actions(engagement_id: str) -> ActionListResponse:
        active_store.get_engagement(engagement_id)
        actions = tuple(
            action.model_dump(mode="json")
            for action in active_action_governance_store.list(engagement_id)
        )
        return ActionListResponse(
            engagement_id=engagement_id,
            actions=actions,
            count=len(actions),
        )
    @app.get(
        "/engagements/{engagement_id}/actions/{action_id}",
        response_model=ActionMutationResponse,
    )
    def get_action(engagement_id: str, action_id: str) -> ActionMutationResponse:
        active_store.get_engagement(engagement_id)
        action = active_action_governance_store.get(engagement_id, action_id)
        if action is None:
            raise ContractViolation("action not found")
        return ActionMutationResponse(
            engagement_id=engagement_id,
            action=action.model_dump(mode="json"),
        )
    @app.post(
        "/engagements/{engagement_id}/actions/{action_id}:execute",
        response_model=ActionMutationResponse,
    )
    def execute_action(
        engagement_id: str,
        action_id: str,
        actor_id: str = Query(default="agent_worker", min_length=1, max_length=120),
    ) -> ActionMutationResponse:
        active_store.get_engagement(engagement_id)
        action = active_action_governance_store.mark_executed(engagement_id, action_id)
        if action is None:
            raise ContractViolation("action not found")
        emit_control_plane_event(active_store,
            engagement_id,
            event_type="action_governance.executed",
            actor=actor_id,
            payload={
                "schema_version": "netsec.action_governance_event/1",
                "action_id": action_id,
                "tool_id": action.tool_id,
            },
        )
        return ActionMutationResponse(
            engagement_id=engagement_id,
            action=action.model_dump(mode="json"),
        )
    @app.post(
        "/engagements/{engagement_id}/actions/{action_id}:rollback",
        response_model=ActionMutationResponse,
    )
    def rollback_action(
        engagement_id: str,
        action_id: str,
        request: ActionRollbackRequest,
    ) -> ActionMutationResponse:
        active_store.get_engagement(engagement_id)
        action = active_action_governance_store.mark_rolled_back(
            engagement_id,
            action_id,
            note=request.note,
        )
        if action is None:
            raise ContractViolation("action not found")
        emit_control_plane_event(active_store,
            engagement_id,
            event_type="action_governance.rolled_back",
            actor=request.actor_id,
            payload={
                "schema_version": "netsec.action_governance_event/1",
                "action_id": action_id,
                "tool_id": action.tool_id,
                "note": action.rollback_note,
            },
        )
        return ActionMutationResponse(
            engagement_id=engagement_id,
            action=action.model_dump(mode="json"),
        )
