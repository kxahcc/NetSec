from __future__ import annotations
from __future__ import annotations
from .event_emitter import emit_control_plane_event

from fastapi import Query
from netsec_v2_contracts import (
    ContractViolation,
)
from .roe import (
    RoECheckRequest,
    RoECheckResult,
    RoECreateRequest,
    RoEResponse,
)

from typing import Any
# NOTE: no names from the wildcard imports are used by this module.



def register_engagement_roe_routes(
    app: Any,
    *,
    active_roe_store: Any,
    active_store: Any,
) -> None:
    @app.get("/engagements/{engagement_id}/roe", response_model=RoEResponse)
    def get_roe(engagement_id: str) -> RoEResponse:
        active_store.get_engagement(engagement_id)
        roe = active_roe_store.get_active(engagement_id)
        return RoEResponse(
            engagement_id=engagement_id,
            roe=roe.model_dump(mode="json") if roe else None,
        )
    @app.post("/engagements/{engagement_id}/roe", response_model=RoEResponse)
    def upsert_roe(
        engagement_id: str,
        request: RoECreateRequest,
    ) -> RoEResponse:
        active_store.get_engagement(engagement_id)
        roe = active_roe_store.upsert(engagement_id, request)
        emit_control_plane_event(active_store,
            engagement_id,
            event_type="roe.updated",
            actor=request.actor_id,
            payload={
                "schema_version": "netsec.roe_event/1",
                "roe_id": roe.roe_id,
                "scope_roots": list(roe.scope_roots),
                "destructive_max_score": roe.destructive_max_score,
                "allow_authenticated": roe.allow_authenticated,
                "allow_canary": roe.allow_canary,
                "allow_oob": roe.allow_oob,
            },
        )
        return RoEResponse(
            engagement_id=engagement_id,
            roe=roe.model_dump(mode="json"),
        )
    @app.post(
        "/engagements/{engagement_id}/roe:check",
        response_model=RoECheckResult,
    )
    def check_roe_action(
        engagement_id: str,
        request: RoECheckRequest,
    ) -> RoECheckResult:
        active_store.get_engagement(engagement_id)
        return active_roe_store.check(
            engagement_id,
            request.tool_id,
            request.arguments,
        )
    @app.post(
        "/engagements/{engagement_id}/roe/{roe_id}:expire",
        response_model=RoEResponse,
    )
    def expire_roe(
        engagement_id: str,
        roe_id: str,
        actor_id: str = Query(default="operator", min_length=1, max_length=120),
    ) -> RoEResponse:
        active_store.get_engagement(engagement_id)
        roe = active_roe_store.expire(engagement_id, roe_id, actor_id)
        if roe is None:
            raise ContractViolation("roe not found")
        emit_control_plane_event(active_store,
            engagement_id,
            event_type="roe.expired",
            actor=actor_id,
            payload={
                "schema_version": "netsec.roe_event/1",
                "roe_id": roe_id,
            },
        )
        return RoEResponse(
            engagement_id=engagement_id,
            roe=roe.model_dump(mode="json"),
        )
