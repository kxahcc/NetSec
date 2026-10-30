from __future__ import annotations
from __future__ import annotations
from .event_emitter import emit_control_plane_event

from fastapi import Query
from netsec_v2_contracts import (
    ContractViolation,
    HostRunRecord,
)
from .attack_chains import (
    AttackChainAdvanceRequest,
    AttackChainRollbackRequest,
    advance_attack_chain as advance_attack_chain_execution,
    build_attack_chains_from_events,
    materialize_attack_chains,
    orchestrate_attack_chains,
    rollback_attack_chain,
)

from typing import Any
from .app_models import (
    AssetIdsRequest,
    ChainAdvanceResponse,
    ChainArtifactPublishRequest,
)



def register_engagement_attack_chain_routes(
    app: Any,
    *,
    active_host_scheduler: Any,
    active_store: Any,
) -> None:
    @app.get("/engagements/{engagement_id}/attack-chains")
    def list_engagement_attack_chains(engagement_id: str) -> dict[str, object]:
        active_store.get_engagement(engagement_id)
        chains = build_attack_chains_from_events(
            engagement_id=engagement_id,
            events=active_store.list_events(engagement_id),
        )
        return {
            "engagement_id": engagement_id,
            "chains": [chain.model_dump(mode="json") for chain in chains],
        }
    @app.post("/engagements/{engagement_id}/attack-chains:materialize")
    def materialize_engagement_attack_chains(
        engagement_id: str,
        actor_id: str = Query(default="operator", min_length=1, max_length=120),
    ) -> dict[str, object]:
        active_store.get_engagement(engagement_id)
        events = materialize_attack_chains(
            active_store,
            engagement_id,
            actor_id=actor_id,
        )
        return {
            "engagement_id": engagement_id,
            "created_event_count": len(events),
            "chains": [
                chain.model_dump(mode="json")
                for chain in build_attack_chains_from_events(
                    engagement_id=engagement_id,
                    events=active_store.list_events(engagement_id),
                )
            ],
        }
    @app.post("/engagements/{engagement_id}/attack-chains:orchestrate")
    def orchestrate_engagement_attack_chains(
        engagement_id: str,
        actor_id: str = Query(default="attack_chain_orchestrator", min_length=1, max_length=120),
    ) -> dict[str, object]:
        active_store.get_engagement(engagement_id)
        events = orchestrate_attack_chains(
            active_store,
            engagement_id,
            actor_id=actor_id,
        )
        return {
            "engagement_id": engagement_id,
            "event_count": len(events),
            "chains": [
                chain.model_dump(mode="json")
                for chain in build_attack_chains_from_events(
                    engagement_id=engagement_id,
                    events=active_store.list_events(engagement_id),
                )
            ],
        }
    @app.post("/engagements/{engagement_id}/attack-chains/{chain_id}:advance-step")
    def advance_engagement_attack_chain_step(
        engagement_id: str,
        chain_id: str,
        request: AttackChainAdvanceRequest,
    ) -> dict[str, object]:
        active_store.get_engagement(engagement_id)
        try:
            chain, events = advance_attack_chain_execution(
                active_store,
                engagement_id,
                chain_id,
                request,
            )
        except ValueError as exc:
            raise ContractViolation(str(exc)) from exc
        return {
            "engagement_id": engagement_id,
            "chain": chain.model_dump(mode="json"),
            "event_ids": [event.event_id for event in events],
        }
    @app.post("/engagements/{engagement_id}/attack-chains/{chain_id}:rollback")
    def rollback_engagement_attack_chain(
        engagement_id: str,
        chain_id: str,
        request: AttackChainRollbackRequest,
    ) -> dict[str, object]:
        active_store.get_engagement(engagement_id)
        chains = build_attack_chains_from_events(
            engagement_id=engagement_id,
            events=active_store.list_events(engagement_id),
        )
        chain = next(
            (item for item in chains if item.chain_id == chain_id),
            None,
        )
        if chain is None:
            raise ContractViolation("attack chain not found")
        rolled = rollback_attack_chain(chain, note=request.note)
        event = emit_control_plane_event(active_store,
            engagement_id,
            event_type="attack_chain.rolled_back",
            actor=request.actor_id,
            payload={
                "chain_id": chain_id,
                "chain": rolled.model_dump(mode="json"),
                "note": request.note,
            },
        )
        return {
            "engagement_id": engagement_id,
            "chain": rolled.model_dump(mode="json"),
            "event_id": event.event_id,
        }
    @app.post(
        "/engagements/{engagement_id}/attack-chains/{chain_id}:publish-artifact",
        response_model=HostRunRecord,
    )
    def publish_chain_artifact(
        engagement_id: str,
        chain_id: str,
        request: ChainArtifactPublishRequest,
    ) -> HostRunRecord:
        active_store.get_engagement(engagement_id)
        return active_host_scheduler.publish_chain_artifact(
            engagement_id,
            chain_id,
            source_asset_id=request.asset_id,
            artifact=request.artifact,
            actor=request.actor_id,
        )
    @app.post(
        "/engagements/{engagement_id}/attack-chains/{chain_id}:advance",
        response_model=ChainAdvanceResponse,
    )
    def advance_attack_chain(
        engagement_id: str,
        chain_id: str,
        request: AssetIdsRequest,
    ) -> ChainAdvanceResponse:
        active_store.get_engagement(engagement_id)
        started = active_host_scheduler.advance_chain(
            engagement_id,
            chain_id,
            actor=request.actor_id,
        )
        if started is None:
            return ChainAdvanceResponse(
                engagement_id=engagement_id,
                chain_id=chain_id,
                status="idle",
                message="No prepared next step; earlier steps may still be running.",
            )
        return ChainAdvanceResponse(
            engagement_id=engagement_id,
            chain_id=chain_id,
            started_run_id=started.run_id,
            status=started.status.value,
            message="Chain advanced to the next prepared step.",
        )
