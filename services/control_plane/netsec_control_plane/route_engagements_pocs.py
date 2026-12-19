from __future__ import annotations
from __future__ import annotations
from .event_emitter import emit_control_plane_event

from netsec_v2_contracts import (
    ContractViolation,
)
from .poc_contracts import (
    PoCContract,
    PoCCreateRequest,
    PoCListResponse,
    PoCVerifyRequest,
    PoCVerifyResponse,
    verify_poc_response,
)

from typing import Any
# NOTE: no names from the wildcard imports are used by this module.



def register_engagement_poc_routes(
    app: Any,
    *,
    active_canary_store: Any,
    active_poc_store: Any,
    active_store: Any,
) -> None:
    @app.get("/engagements/{engagement_id}/pocs", response_model=PoCListResponse)
    def list_poc_contracts(engagement_id: str) -> PoCListResponse:
        active_store.get_engagement(engagement_id)
        pocs = tuple(
            poc.model_dump(mode="json") for poc in active_poc_store.list(engagement_id)
        )
        return PoCListResponse(
            engagement_id=engagement_id,
            pocs=pocs,
            count=len(pocs),
        )
    @app.post("/engagements/{engagement_id}/pocs", response_model=PoCContract)
    def create_poc_contract(
        engagement_id: str,
        request: PoCCreateRequest,
    ) -> PoCContract:
        active_store.get_engagement(engagement_id)
        poc = active_poc_store.create(engagement_id, request)
        emit_control_plane_event(active_store,
            engagement_id,
            event_type="poc_contract.created",
            actor=request.actor_id,
            payload={
                "schema_version": "netsec.poc_event/1",
                "poc_id": poc.poc_id,
                "channel_id": poc.channel_id,
                "title": poc.title,
                "tool": poc.tool,
                "canary_id": poc.success_criteria.canary_id,
            },
        )
        return poc
    @app.get(
        "/engagements/{engagement_id}/pocs/{poc_id}",
        response_model=PoCContract,
    )
    def get_poc_contract(engagement_id: str, poc_id: str) -> PoCContract:
        active_store.get_engagement(engagement_id)
        poc = active_poc_store.get(engagement_id, poc_id)
        if poc is None:
            raise ContractViolation("poc contract not found")
        return poc
    @app.post(
        "/engagements/{engagement_id}/pocs/{poc_id}:verify",
        response_model=PoCVerifyResponse,
    )
    def verify_poc_contract(
        engagement_id: str,
        poc_id: str,
        request: PoCVerifyRequest,
    ) -> PoCVerifyResponse:
        active_store.get_engagement(engagement_id)
        poc = active_poc_store.get(engagement_id, poc_id)
        if poc is None:
            raise ContractViolation("poc contract not found")
        canary_id = poc.success_criteria.canary_id.strip()
        if canary_id:
            canary = active_canary_store.get(engagement_id, canary_id)
            if canary is None or canary.status in {"expired", "revoked"}:
                raise ContractViolation("referenced canary is missing, expired or revoked")
        verdict, checks, reason = verify_poc_response(
            poc,
            response_status=request.response_status,
            response_length=request.response_length,
            response_text=request.response_text,
            canary_hits=request.canary_hits,
            oob_hit=request.oob_hit,
        )
        evidence_ref_ids = tuple(
            str(item)
            for item in request.canary_hits
            if item.startswith("ev:") or item.startswith("evidence:")
        )
        updated = active_poc_store.update_verdict(
            engagement_id,
            poc_id,
            verdict=verdict,
            evidence_ref_ids=evidence_ref_ids,
            reason=reason,
        )
        final = updated or poc
        emit_control_plane_event(active_store,
            engagement_id,
            event_type="poc_contract.verified",
            actor=request.actor_id,
            payload={
                "schema_version": "netsec.poc_event/1",
                "poc_id": poc_id,
                "verdict": verdict,
                "reason": reason,
                "canary_id": canary_id,
            },
        )
        return PoCVerifyResponse(
            engagement_id=engagement_id,
            poc_id=poc_id,
            verdict=verdict,
            checks=checks,
            reason=reason,
            poc=final.model_dump(mode="json"),
        )
