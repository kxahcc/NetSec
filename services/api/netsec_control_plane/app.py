from __future__ import annotations

from datetime import datetime

from fastapi import FastAPI
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from netsec_v2_contracts import AgentEvent, ApprovalDecision, Asset, ContractViolation, ScopePolicySnapshot
from netsec_web_intel_agent import DiscoveredAsset

from .engagements import EngagementCreateRequest
from .server import ServerSettings, require_safe_bind
from .store import InMemoryControlPlaneStore


class EngagementResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement_id: str
    scope_snapshot: ScopePolicySnapshot
    created_at: datetime


class IngestAssetsRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    discoveries: tuple[DiscoveredAsset, ...] = Field(min_length=1)


class AssetIngestionResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement_id: str
    assets: tuple[Asset, ...]
    boundary_assessments: tuple[dict, ...]
    event: AgentEvent


class AssetListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    assets: tuple[Asset, ...]


class AssetIdsRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    asset_ids: tuple[str, ...] = Field(min_length=1)
    actor_id: str = Field(default="operator", min_length=1)
    reason: str | None = None


class AssetApprovalResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement_id: str
    decision: ApprovalDecision
    assets: tuple[Asset, ...]
    event: AgentEvent


class TargetSelectionResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement_id: str
    decision: ApprovalDecision
    selected_assets: tuple[Asset, ...]
    event: AgentEvent


class EventListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    events: tuple[AgentEvent, ...]


def create_app(
    *,
    store: InMemoryControlPlaneStore | None = None,
    settings: ServerSettings | None = None,
) -> FastAPI:
    active_settings = settings or ServerSettings()
    require_safe_bind(active_settings)
    active_store = store or InMemoryControlPlaneStore()
    app = FastAPI(title="NetSec Control Plane", version="2.0.0-alpha")
    app.state.store = active_store
    app.state.settings = active_settings

    @app.exception_handler(ContractViolation)
    async def contract_violation_handler(_, exc: ContractViolation):  # type: ignore[no-untyped-def]
        return JSONResponse(status_code=400, content={"detail": str(exc)})

    @app.get("/health")
    def health() -> dict[str, str | int | bool]:
        return {
            "status": "ok",
            "host": active_settings.host,
            "port": active_settings.port,
            "auth_enabled": active_settings.auth_enabled,
        }

    @app.post("/engagements", response_model=EngagementResponse)
    def create_engagement(request: EngagementCreateRequest) -> EngagementResponse:
        record = active_store.create_engagement(request)
        return EngagementResponse(
            engagement_id=record.engagement_id,
            scope_snapshot=record.scope_snapshot,
            created_at=record.created_at,
        )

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
    def list_assets(engagement_id: str) -> AssetListResponse:
        return AssetListResponse(assets=active_store.list_assets(engagement_id))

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
        result = active_store.select_targets(
            engagement_id,
            request.asset_ids,
            actor_id=request.actor_id,
            reason=request.reason,
        )
        return TargetSelectionResponse(
            engagement_id=result.engagement_id,
            decision=result.decision,
            selected_assets=result.selected_assets,
            event=result.event,
        )

    @app.get("/engagements/{engagement_id}/events", response_model=EventListResponse)
    def list_events(engagement_id: str) -> EventListResponse:
        return EventListResponse(events=active_store.list_events(engagement_id))

    return app
