from __future__ import annotations
from __future__ import annotations
from .event_emitter import emit_control_plane_event

from netsec_v2_contracts import (
    ContractViolation,
)
from .spa_snapshot import (
    SpaSnapshot,
    SpaSnapshotCreateRequest,
    SpaSnapshotListResponse,
)

from typing import Any
# NOTE: no names from the wildcard imports are used by this module.



def register_engagement_spa_snapshot_routes(
    app: Any,
    *,
    active_spa_snapshot_store: Any,
    active_store: Any,
) -> None:
    @app.post(
        "/engagements/{engagement_id}/spa-snapshots",
        response_model=SpaSnapshot,
    )
    def create_spa_snapshot(
        engagement_id: str,
        request: SpaSnapshotCreateRequest,
    ) -> SpaSnapshot:
        active_store.get_engagement(engagement_id)
        snapshot = active_spa_snapshot_store.create(engagement_id, request)
        emit_control_plane_event(active_store,
            engagement_id,
            event_type="spa_snapshot.created",
            actor=request.actor_id,
            payload={
                "schema_version": "netsec.spa_snapshot_event/1",
                "snapshot_id": snapshot.snapshot_id,
                "target": snapshot.target,
                "final_url": snapshot.final_url,
                "route_count": len(snapshot.routes),
                "api_call_count": len(snapshot.api_calls),
            },
        )
        return snapshot
    @app.get(
        "/engagements/{engagement_id}/spa-snapshots",
        response_model=SpaSnapshotListResponse,
    )
    def list_spa_snapshots(engagement_id: str) -> SpaSnapshotListResponse:
        active_store.get_engagement(engagement_id)
        snapshots = tuple(
            snapshot.model_dump(mode="json")
            for snapshot in active_spa_snapshot_store.list(engagement_id)
        )
        return SpaSnapshotListResponse(
            engagement_id=engagement_id,
            snapshots=snapshots,
            count=len(snapshots),
        )
    @app.get(
        "/engagements/{engagement_id}/spa-snapshots/{snapshot_id}",
        response_model=SpaSnapshot,
    )
    def get_spa_snapshot(engagement_id: str, snapshot_id: str) -> SpaSnapshot:
        active_store.get_engagement(engagement_id)
        snapshot = active_spa_snapshot_store.get(engagement_id, snapshot_id)
        if snapshot is None:
            raise ContractViolation("spa snapshot not found")
        return snapshot
