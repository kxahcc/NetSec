from __future__ import annotations
from __future__ import annotations
from .event_emitter import emit_control_plane_event

from starlette.exceptions import HTTPException as StarletteHTTPException
from fastapi import Query

from typing import Any
from .app_helpers import (
    _active_quotas_for_engagement,
    _asset_graph_sync_payload,
    _build_asset_graph,
    _quota_state_response,
)
from .app_models import (
    AssetApprovalResponse,
    AssetGraphNeo4jSyncResponse,
    AssetGraphResponse,
    AssetIdsRequest,
    AssetIngestionResponse,
    AssetListResponse,
    AttackGraphExpandRequest,
    AttackGraphExpandResponse,
    IngestAssetsRequest,
    QuotaAdjustmentRequest,
    QuotaAdjustmentResponse,
    QuotaStateResponse,
    TargetSelectionResponse,
)



def register_engagement_asset_routes(
    app: Any,
    *,
    active_knowledge_graph_replica: Any,
    active_store: Any,
) -> None:
    @app.post("/engagements/{engagement_id}/assets:ingest", response_model=AssetIngestionResponse)
    def ingest_assets(engagement_id: str, request: IngestAssetsRequest) -> AssetIngestionResponse:
        result = active_store.ingest_discovered_assets(engagement_id, request.discoveries)
        return AssetIngestionResponse(
            engagement_id=result.engagement_id,
            assets=result.assets,
            boundary_assessments=tuple(item.model_dump(mode="json") for item in result.boundary_assessments),
            event=result.event,
        )
    @app.get("/engagements/{engagement_id}/assets", response_model=AssetListResponse)
    def list_assets(
        engagement_id: str,
        asset_type: str = Query(default="", max_length=60),
        status: str = Query(default="", max_length=40),
        offset: int = Query(default=0, ge=0),
        limit: int = Query(default=0, ge=0, le=1000),
    ) -> AssetListResponse:
        """List assets, optionally filtered and paged.

        Stage 1 can produce hundreds of assets; the asset page needs to page and
        group them without pulling the whole inventory into the browser on every
        poll.  ``asset_type``/``status`` are exact-match filters and
        ``offset``/``limit`` apply after filtering (``limit=0`` means "all",
        which keeps the previous behaviour for existing callers).
        """

        assets = tuple(active_store.list_assets(engagement_id))
        wanted_type = str(asset_type or "").strip().lower()
        wanted_status = str(status or "").strip().lower()
        if wanted_type:
            assets = tuple(item for item in assets if str(item.asset_type) == wanted_type)
        if wanted_status:
            assets = tuple(item for item in assets if str(item.status) == wanted_status)
        total = len(assets)
        if limit:
            assets = assets[offset : offset + limit]
        elif offset:
            assets = assets[offset:]
        return AssetListResponse(assets=assets, total=total, offset=offset, limit=limit)
    @app.get("/engagements/{engagement_id}/asset-graph", response_model=AssetGraphResponse)
    def get_asset_graph(engagement_id: str) -> AssetGraphResponse:
        active_store.get_engagement(engagement_id)
        return _build_asset_graph(
            engagement_id,
            assets=active_store.list_assets(engagement_id),
            assessment=active_store.get_web_assessment(engagement_id),
            events=active_store.list_events(engagement_id),
        )
    @app.post(
        "/engagements/{engagement_id}/asset-graph:sync-neo4j",
        response_model=AssetGraphNeo4jSyncResponse,
    )
    def sync_asset_graph_neo4j(engagement_id: str, request: AssetIdsRequest) -> AssetGraphNeo4jSyncResponse:
        active_store.get_engagement(engagement_id)
        if active_knowledge_graph_replica is None:
            return AssetGraphNeo4jSyncResponse(
                engagement_id=engagement_id,
                synced=False,
                reason="Neo4j knowledge graph replica is not enabled (knowledge.graph.provider != neo4j).",
            )
        try:
            counts = active_knowledge_graph_replica.replace_asset_graph(
                _asset_graph_sync_payload(active_store, engagement_id)
            )
            emit_control_plane_event(active_store,
                engagement_id,
                event_type="asset_graph.neo4j_synced",
                actor=request.actor_id,
                payload={"counts": counts},
            )
            return AssetGraphNeo4jSyncResponse(
                engagement_id=engagement_id,
                synced=True,
                counts=counts,
            )
        except Exception as exc:  # noqa: BLE001 - surface sync failure to operator.
            return AssetGraphNeo4jSyncResponse(
                engagement_id=engagement_id,
                synced=False,
                reason=f"{type(exc).__name__}: {exc}",
            )
    @app.post(
        "/engagements/{engagement_id}/attack-graph:expand",
        response_model=AttackGraphExpandResponse,
    )
    def expand_attack_graph(engagement_id: str, request: AttackGraphExpandRequest) -> AttackGraphExpandResponse:
        active_store.get_engagement(engagement_id)
        if active_knowledge_graph_replica is None:
            raise StarletteHTTPException(
                status_code=409,
                detail="Neo4j knowledge graph replica is not enabled (knowledge.graph.provider != neo4j).",
            )
        try:
            result = active_knowledge_graph_replica.expand_asset_graph(
                engagement_id=engagement_id,
                asset_ids=request.asset_ids,
                max_hops=request.max_hops,
            )
            return AttackGraphExpandResponse(
                engagement_id=engagement_id,
                nodes=tuple(result.get("nodes") or ()),
                edges=tuple(result.get("edges") or ()),
            )
        except Exception as exc:  # noqa: BLE001 - surface expand failure to operator.
            raise StarletteHTTPException(status_code=502, detail=f"{type(exc).__name__}: {exc}")
    @app.post("/engagements/{engagement_id}/assets:approve", response_model=AssetApprovalResponse)
    def approve_assets(engagement_id: str, request: AssetIdsRequest) -> AssetApprovalResponse:
        result = active_store.approve_assets(
            engagement_id,
            request.asset_ids,
            actor_id=request.actor_id,
            reason=request.reason,
        )
        return AssetApprovalResponse(
            engagement_id=result.engagement_id,
            decision=result.decision,
            assets=result.assets,
            event=result.event,
        )
    @app.post("/engagements/{engagement_id}/assets:reject", response_model=AssetApprovalResponse)
    def reject_assets(engagement_id: str, request: AssetIdsRequest) -> AssetApprovalResponse:
        result = active_store.reject_assets(
            engagement_id,
            request.asset_ids,
            actor_id=request.actor_id,
            reason=request.reason,
        )
        return AssetApprovalResponse(
            engagement_id=result.engagement_id,
            decision=result.decision,
            assets=result.assets,
            event=result.event,
        )
    @app.post("/engagements/{engagement_id}/targets:select", response_model=TargetSelectionResponse)
    def select_targets(engagement_id: str, request: AssetIdsRequest) -> TargetSelectionResponse:
        def validated_routes() -> tuple[dict[str, str], ...]:
            """The per-target lanes a selection may carry (C42).

            The platform checks the *shape*: a route must name a selected asset, a lane from
            the role registry (or ``both``, for a target handed to no single lane), and a
            reason.  It does not decide the route -- that is the selection layer's call.
            """

            from .role_registry import ROLES
            from .store import ContractViolation

            known = set(ROLES) | {"both"}
            selected = {str(asset_id) for asset_id in request.asset_ids}
            rows: list[dict[str, str]] = []
            for route in request.routes or ():
                asset_id = str(getattr(route, "asset_id", "") or "").strip()
                lane = str(getattr(route, "lane", "") or "").strip().lower()
                if asset_id not in selected:
                    raise ContractViolation(
                        f"route names an asset that was not selected: {asset_id or '<empty>'}"
                    )
                if lane not in known:
                    raise ContractViolation(
                        f"route lane {lane or '<empty>'} is not one of {sorted(known)}"
                    )
                rows.append(
                    {
                        "asset_id": asset_id,
                        "lane": lane,
                        "reason": str(getattr(route, "reason", "") or "")[:600],
                    }
                )
            return tuple(rows)

        result = active_store.select_targets(
            engagement_id,
            request.asset_ids,
            actor_id=request.actor_id,
            quotas=_active_quotas_for_engagement(active_store, engagement_id),
            reason=request.reason,
            # C42: the selection carries the path for each target, and the platform only
            # checks that a named route belongs to a selected target with a stated reason.
            routes=validated_routes(),
        )
        return TargetSelectionResponse(
            engagement_id=result.engagement_id,
            decision=result.decision,
            selected_assets=result.selected_assets,
            event=result.event,
        )
    @app.get("/engagements/{engagement_id}/quotas", response_model=QuotaStateResponse)
    def get_engagement_quotas(engagement_id: str) -> QuotaStateResponse:
        return _quota_state_response(active_store, engagement_id)
    @app.post("/engagements/{engagement_id}/quotas:adjust", response_model=QuotaAdjustmentResponse)
    def adjust_engagement_quotas(engagement_id: str, request: QuotaAdjustmentRequest) -> QuotaAdjustmentResponse:
        result = active_store.adjust_quotas(
            engagement_id,
            request.quotas,
            actor_id=request.actor_id,
            reason=request.reason,
        )
        state = _quota_state_response(active_store, engagement_id)
        return QuotaAdjustmentResponse(
            engagement_id=engagement_id,
            baseline_quotas=result.baseline_quotas,
            active_quotas=state.active_quotas,
            adjustment_count=state.adjustment_count,
            latest_decision=state.latest_decision,
            latest_event=state.latest_event,
            decision=result.decision,
            event=result.event,
        )
