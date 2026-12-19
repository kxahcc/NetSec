from __future__ import annotations
from __future__ import annotations
from .event_emitter import emit_control_plane_event

from fastapi import Query
from netsec_v2_contracts import (
    ContractViolation,
)
from .canary_validation import (
    CanaryCreateRequest,
    CanaryListResponse,
    CanaryMutationResponse,
    CanaryObserveRequest,
)

from typing import Any
# NOTE: no names from the wildcard imports are used by this module.



def register_engagement_canary_routes(
    app: Any,
    *,
    active_canary_store: Any,
    active_store: Any,
) -> None:
    @app.get("/engagements/{engagement_id}/canaries", response_model=CanaryListResponse)
    def list_canaries(engagement_id: str) -> CanaryListResponse:
        active_store.get_engagement(engagement_id)
        canaries = tuple(record.model_dump(mode="json") for record in active_canary_store.list(engagement_id))
        return CanaryListResponse(
            engagement_id=engagement_id,
            canaries=canaries,
            count=len(canaries),
        )
    @app.post("/engagements/{engagement_id}/canaries:create", response_model=CanaryMutationResponse)
    def create_canary(
        engagement_id: str,
        request: CanaryCreateRequest,
    ) -> CanaryMutationResponse:
        active_store.get_engagement(engagement_id)
        record = active_canary_store.create(engagement_id, request)
        emit_control_plane_event(active_store,
            engagement_id,
            event_type="canary.created",
            actor=request.actor_id,
            payload={
                "schema_version": "netsec.canary_event/1",
                "canary_id": record.canary_id,
                "kind": record.kind,
                "target": record.target,
                "channel_id": record.channel_id,
                "purpose": record.purpose,
                "expected_locations": list(record.expected_locations),
            },
        )
        return CanaryMutationResponse(
            engagement_id=engagement_id,
            canary_id=record.canary_id,
            status=record.status,
            canary=record.model_dump(mode="json"),
        )
    @app.post("/engagements/{engagement_id}/canaries:observe", response_model=CanaryMutationResponse)
    def observe_canary(
        engagement_id: str,
        request: CanaryObserveRequest,
    ) -> CanaryMutationResponse:
        active_store.get_engagement(engagement_id)
        primary, matches = active_canary_store.observe(engagement_id, request)
        if primary is None:
            raise ContractViolation("no active canary matched")
        for match in matches:
            emit_control_plane_event(active_store,
                engagement_id,
                event_type="canary.observed",
                actor=request.actor_id,
                payload={
                    "schema_version": "netsec.canary_event/1",
                    "canary_id": match["canary_id"],
                    "location": match["location"],
                    "status": match["status"],
                    "seen_channels": match["seen_channels"],
                    "evidence_ref_id": request.evidence_ref_id,
                },
            )
        return CanaryMutationResponse(
            engagement_id=engagement_id,
            canary_id=primary.canary_id,
            status=primary.status,
            canary=primary.model_dump(mode="json"),
            matches=matches,
        )
    @app.post(
        "/engagements/{engagement_id}/canaries/{canary_id}:expire",
        response_model=CanaryMutationResponse,
    )
    def expire_canary(
        engagement_id: str,
        canary_id: str,
        actor_id: str = Query(default="operator", min_length=1, max_length=120),
    ) -> CanaryMutationResponse:
        active_store.get_engagement(engagement_id)
        record = active_canary_store.expire(engagement_id, canary_id, actor_id)
        if record is None:
            raise ContractViolation("canary not found")
        emit_control_plane_event(active_store,
            engagement_id,
            event_type="canary.expired",
            actor=actor_id,
            payload={
                "schema_version": "netsec.canary_event/1",
                "canary_id": canary_id,
            },
        )
        return CanaryMutationResponse(
            engagement_id=engagement_id,
            canary_id=canary_id,
            status=record.status,
            canary=record.model_dump(mode="json"),
        )
