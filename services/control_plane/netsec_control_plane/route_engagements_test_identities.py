from __future__ import annotations
from __future__ import annotations
from .event_emitter import emit_control_plane_event

from fastapi import Query
from netsec_v2_contracts import (
    ContractViolation,
)
from .test_identities import (
    TestIdentityCreateRequest,
    TestIdentityListResponse,
    TestIdentityMutationResponse,
    TestIdentityReadRequest,
    TestIdentityReadResponse,
)

from typing import Any
# NOTE: no names from the wildcard imports are used by this module.



def register_engagement_test_identity_routes(
    app: Any,
    *,
    active_store: Any,
    active_test_identity_store: Any,
) -> None:
    @app.get("/engagements/{engagement_id}/test-identities", response_model=TestIdentityListResponse)
    def list_test_identities(engagement_id: str) -> TestIdentityListResponse:
        active_store.get_engagement(engagement_id)
        identities = tuple(item.redacted() for item in active_test_identity_store.list(engagement_id))
        return TestIdentityListResponse(
            engagement_id=engagement_id,
            identities=identities,
            count=len(identities),
        )
    @app.post("/engagements/{engagement_id}/test-identities", response_model=TestIdentityMutationResponse)
    def create_test_identity(
        engagement_id: str,
        request: TestIdentityCreateRequest,
    ) -> TestIdentityMutationResponse:
        active_store.get_engagement(engagement_id)
        record = active_test_identity_store.create(engagement_id, request)
        event = emit_control_plane_event(active_store,
            engagement_id,
            event_type="test_identity.created",
            actor=request.actor_id,
            payload={
                "schema_version": "netsec.test_identity_event/1",
                "identity_id": record.identity_id,
                "label": record.label,
                "kind": record.kind,
                "target": record.target,
                "username": record.username,
                "has_secret": bool(record.secret),
            },
        )
        return TestIdentityMutationResponse(
            identity_id=record.identity_id,
            status=record.status,
            event=event.model_dump(mode="json"),
        )
    @app.post(
        "/engagements/{engagement_id}/test-identities:read",
        response_model=TestIdentityReadResponse,
    )
    def read_test_identity(
        engagement_id: str,
        request: TestIdentityReadRequest,
    ) -> TestIdentityReadResponse:
        active_store.get_engagement(engagement_id)
        record = None
        if request.identity_id.strip():
            record = active_test_identity_store.get(engagement_id, request.identity_id.strip())
        elif request.label.strip():
            record = next(
                (
                    item
                    for item in active_test_identity_store.list(engagement_id)
                    if item.label == request.label.strip()
                ),
                None,
            )
        if record is None or record.status != "active":
            raise ContractViolation("test identity not found or revoked")
        event = emit_control_plane_event(active_store,
            engagement_id,
            event_type="test_identity.read",
            actor=request.actor_id,
            payload={
                "schema_version": "netsec.test_identity_event/1",
                "identity_id": record.identity_id,
                "label": record.label,
                "reason": request.reason,
            },
        )
        return TestIdentityReadResponse(
            identity=record.model_dump(mode="json"),
            event=event.model_dump(mode="json"),
        )
    @app.post(
        "/engagements/{engagement_id}/test-identities/{identity_id}:revoke",
        response_model=TestIdentityMutationResponse,
    )
    def revoke_test_identity(
        engagement_id: str,
        identity_id: str,
        actor_id: str = Query(default="operator", min_length=1, max_length=120),
    ) -> TestIdentityMutationResponse:
        active_store.get_engagement(engagement_id)
        record = active_test_identity_store.revoke(engagement_id, identity_id, actor_id)
        if record is None:
            raise ContractViolation("test identity not found")
        event = emit_control_plane_event(active_store,
            engagement_id,
            event_type="test_identity.revoked",
            actor=actor_id,
            payload={
                "schema_version": "netsec.test_identity_event/1",
                "identity_id": identity_id,
                "label": record.label,
            },
        )
        return TestIdentityMutationResponse(
            identity_id=identity_id,
            status=record.status,
            event=event.model_dump(mode="json"),
        )
