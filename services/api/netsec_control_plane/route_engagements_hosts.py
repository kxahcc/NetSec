from __future__ import annotations

from fastapi import Query
from netsec_v2_contracts import (
    ContractViolation,
)
from .host_evidence import (
    HostRunEvidenceSyncResponse,
    collect_host_run_evidence_sync_records,
    find_host_run_evidence_sync_event,
    find_host_run_evidence_sync_record,
    sync_host_run_evidence,
)
from .recovery import build_host_run_recovery_response
from .capability_probe_executor import discover_cookie_jars, discover_credentials

from typing import Any

from .app_helpers import *  # noqa: F403,F405
from .app_models import *  # noqa: F403,F405


def register_engagement_host_routes(
    app: Any,
    *,
    _cancel_host_runtime_tasks: Any,
    _ensure_host_mission_control_records: Any,
    _inherit_host_mission_context: Any,
    _initialize_prepared_host_graph: Any,
    active_host_scheduler: Any,
    active_knowledge_catalog_store: Any,
    active_knowledge_embedding_provider: Any,
    active_knowledge_registry: Any,
    active_knowledge_sql_store: Any,
    active_mcp_connector_store: Any,
    active_model_config_store: Any,
    active_settings: Any,
    active_skill_registry: Any,
    active_store: Any,
    store: Any,
) -> None:
    @app.get("/engagements/{engagement_id}/host-runs/evidence-syncs", response_model=HostRunEvidenceSyncListResponse)
    def list_host_evidence_syncs(engagement_id: str, run_id: str | None = None) -> HostRunEvidenceSyncListResponse:
        active_store.get_engagement(engagement_id)
        syncs = collect_host_run_evidence_sync_records(active_store.list_events(engagement_id))
        if run_id:
            syncs = tuple(sync for sync in syncs if sync.run_id == run_id)
        latest_sync = syncs[0] if syncs else None
        return HostRunEvidenceSyncListResponse(
            engagement_id=engagement_id,
            run_id=run_id,
            syncs=syncs,
            latest_sync=latest_sync,
            metrics={
                "sync_count": len(syncs),
                "run_count": len({sync.run_id for sync in syncs}),
                "evidence_ref_count": sum(sync.evidence_ref_count for sync in syncs),
                "artifact_count": sum(sync.artifact_count for sync in syncs),
                "raw_artifact_count": sum(sync.raw_artifact_count for sync in syncs),
                "support_artifact_count": sum(sync.support_artifact_count for sync in syncs),
                "latest_sync_at": latest_sync.synced_at.isoformat() if latest_sync else "",
            },
        )
    @app.get(
        "/engagements/{engagement_id}/host-runs/evidence-syncs/{sync_id}",
        response_model=HostRunEvidenceSyncResponse,
    )
    def get_host_evidence_sync(engagement_id: str, sync_id: str) -> HostRunEvidenceSyncResponse:
        active_store.get_engagement(engagement_id)
        events = active_store.list_events(engagement_id)
        sync = find_host_run_evidence_sync_record(events, sync_id)
        if sync is None:
            raise ContractViolation(f"unknown host evidence sync {sync_id}")
        event = find_host_run_evidence_sync_event(events, sync_id)
        if event is None:
            raise ContractViolation(f"host evidence sync {sync_id} is missing its source event")
        record = active_store.get_host_run(engagement_id, sync.run_id)
        try:
            recovery = build_host_run_recovery_response(engagement_id, record, events=events)
        except ValueError as exc:
            raise ContractViolation(str(exc)) from exc
        return HostRunEvidenceSyncResponse(
            engagement_id=engagement_id,
            host_run=record,
            recovery=recovery,
            sync=sync,
            event=event,
        )
    @app.post("/engagements/{engagement_id}/host-runs/{run_id}:run-capability-probes", response_model=dict)
    def run_host_run_capability_probes(
        engagement_id: str,
        run_id: str,
        actor_id: str = Query(default="operator", min_length=1, max_length=120),
        force: bool = Query(False),
    ) -> dict:
        """Run bounded system-side class probes (weak_session / dom_xss /
        setup_unauth) against the host run's channels and append their
        evidence into the engagement event stream for report confirmation."""
        host_run = active_store.get_host_run(engagement_id, run_id)
        events = tuple(store.list_events(engagement_id))
        probed, appended = _host_run_capability_probe_pass(
            store=active_store,
            engagement_id=engagement_id,
            host_run=host_run,
            events=events,
            actor_id=actor_id,
            force=force,
        )
        channels = _host_stage_attack_channels(host_run, events, store=active_store)
        return {
            "engagement_id": engagement_id,
            "run_id": run_id,
            "probed": probed,
            "appended_event_count": len(appended),
            "appended_event_ids": [ev.event_id for ev in appended],
            "debug": {
                "channel_count": len(channels),
                "channels": [
                    {
                        "finding_id": ch.get("finding_id"),
                        "title": str(ch.get("title"))[:80],
                        "category": ch.get("category"),
                        "url": ch.get("url"),
                    }
                    for ch in channels[:30]
                ],
                "credentials": list(discover_credentials(events))[:3],
                "cookie_jars": list(discover_cookie_jars(events))[:8],
                "base_url": str(getattr(getattr(host_run, "handoff", None), "target", None) and host_run.handoff.target.url or ""),
            },
        }
    @app.get("/engagements/{engagement_id}/host-runs", response_model=HostRunListResponse)
    def list_host_runs(engagement_id: str) -> HostRunListResponse:
        return HostRunListResponse(host_runs=active_store.list_host_runs(engagement_id))

    @app.post("/engagements/{engagement_id}/workspace-host-runs/{run_id}:complete")
    def complete_workspace_host_run(engagement_id: str, run_id: str, body: dict[str, Any]) -> dict[str, Any]:
        """Terminal completion hook for the V2 workspace state-machine runner."""
        active_store.get_engagement(engagement_id)
        record = active_store.get_host_run(engagement_id, run_id)
        if str(getattr(record.status, "value", record.status or "")).lower() == "succeeded":
            return {"engagement_id": engagement_id, "host_run_id": run_id, "status": "succeeded", "already_terminal": True}
        try:
            record = active_host_scheduler.complete_host_run(
                engagement_id,
                run_id,
                actor=str(body.get("actor_id") or "agent_runtime"),
                message=str(body.get("message") or "Host Mission completed by the V2 workspace state-machine runner."),
                metadata=body.get("metadata") if isinstance(body.get("metadata"), dict) else None,
            )
        except ContractViolation:
            current = active_store.get_host_run(engagement_id, run_id)
            if str(getattr(current.status, "value", current.status or "")).lower() == "succeeded":
                return {"engagement_id": engagement_id, "host_run_id": run_id, "status": "succeeded", "already_terminal": True}
            raise
        task_id = str(body.get("task_id") or "").strip()
        if task_id:
            active_store.append_event(
                engagement_id,
                event_type="agent_runtime.task_updated",
                actor="agent_runtime",
                run_id=run_id,
                payload={
                    "task_id": task_id,
                    "update": {
                        "status": "completed",
                        "next_action": "V2 workspace state-machine run completed.",
                        "metadata": {"host_state_machine_completed": True},
                    },
                },
            )
        return {
            "engagement_id": engagement_id,
            "host_run_id": run_id,
            "status": str(getattr(record.status, "value", record.status or "")),
        }
    @app.post("/engagements/{engagement_id}/host-runs/{run_id}:start", response_model=HostRunStartResponse)
    def start_host_run(
        engagement_id: str,
        run_id: str,
        request: HostRunStartRequest,
    ) -> HostRunStartResponse:
        record = active_store.get_host_run(engagement_id, run_id)
        if record.status.value == "prepared":
            _require_configured_model_role(
                active_model_config_store,
                "host_pentest",
                operation="starting the Host Agent runtime",
            )
            record = _initialize_prepared_host_graph(
                record,
                actor_id=request.actor_id,
                reason=f"activate Host Mission graph for {run_id}",
                start_runtime=True,
            )
        return HostRunStartResponse(engagement_id=engagement_id, host_run=record)
    @app.post("/engagements/{engagement_id}/host-runs/{run_id}:cancel", response_model=HostRunCancelResponse)
    def cancel_host_run(
        engagement_id: str,
        run_id: str,
        request: HostRunCancelRequest,
    ) -> HostRunCancelResponse:
        record = active_host_scheduler.cancel_host_run(
            engagement_id,
            run_id,
            actor=request.actor_id,
            reason=request.reason,
            terminate_process=request.terminate_process,
        )
        _cancel_host_runtime_tasks(
            record,
            actor_id=request.actor_id,
            reason=request.reason,
        )
        return HostRunCancelResponse(engagement_id=engagement_id, host_run=record)
    @app.post("/engagements/{engagement_id}/host-runs/{run_id}:prepare-resume", response_model=HostRunResumeResponse)
    def prepare_resume_host_run(
        engagement_id: str,
        run_id: str,
        request: HostRunResumeRequest,
    ) -> HostRunResumeResponse:
        record = active_host_scheduler.prepare_resume_host_run(
            engagement_id,
            run_id,
            checkpoint=request.checkpoint,
            actor=request.actor_id,
        )
        record = _initialize_prepared_host_graph(
            record,
            actor_id=request.actor_id,
            reason=f"resume Host Mission {run_id} from durable checkpoint",
        )
        recovery = build_host_run_recovery_response(
            engagement_id,
            record,
            events=active_store.list_events(engagement_id),
        )
        return HostRunResumeResponse(engagement_id=engagement_id, host_run=record, recovery=recovery)
    @app.post("/engagements/{engagement_id}/host-runs/{run_id}:sync-evidence", response_model=HostRunEvidenceSyncResponse)
    def sync_host_run_evidence_route(
        engagement_id: str,
        run_id: str,
        request: HostRunEvidenceSyncRequest,
    ) -> HostRunEvidenceSyncResponse:
        record = active_store.get_host_run(engagement_id, run_id)
        try:
            recovery = build_host_run_recovery_response(
                engagement_id,
                record,
                events=active_store.list_events(engagement_id),
            )
            return sync_host_run_evidence(
                active_store,
                engagement_id,
                record,
                actor=request.actor_id,
                recovery=recovery,
            )
        except ValueError as exc:
            raise ContractViolation(str(exc)) from exc
    @app.get("/engagements/{engagement_id}/host-runs/{run_id}/recovery", response_model=HostRunRecoveryApiResponse)
    def get_host_run_recovery(engagement_id: str, run_id: str) -> HostRunRecoveryApiResponse:
        record = active_store.get_host_run(engagement_id, run_id)
        recovery = build_host_run_recovery_response(
            engagement_id,
            record,
            events=active_store.list_events(engagement_id),
        )
        return HostRunRecoveryApiResponse(engagement_id=engagement_id, recovery=recovery)
