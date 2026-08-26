from __future__ import annotations

from fastapi import Query
from netsec_v2_contracts import (
    ContractViolation,
    HostRunRecord,
    PentestHandoff,
)
from .host_evidence import (
    HostRunEvidenceSyncResponse,
    collect_host_run_evidence_sync_records,
    find_host_run_evidence_sync_event,
    find_host_run_evidence_sync_record,
    sync_host_run_evidence,
)
from .mission_identity import (
    graph_run_id_for,
    host_mission_id,
    runtime_conversation_id,
    stage1_mission_id,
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
    @app.post("/engagements/{engagement_id}/host-runs:prepare", response_model=HostRunPrepareResponse)
    def prepare_host_runs(engagement_id: str, request: HandoffPreviewRequest) -> HostRunPrepareResponse:
        built = _build_stage2_handoffs(active_store, engagement_id, request, model_config_store=active_model_config_store)
        engagement = active_store.get_engagement(engagement_id)
        risk_mode_value = str(
            getattr(getattr(engagement.scope_snapshot, "risk_mode", None), "value", "")
            or getattr(engagement.scope_snapshot, "risk_mode", "")
            or ""
        )
        # G7: auto-start Stage 2 when the operator asks for it or the risk
        # mode explicitly allows unattended progression.  Human gates for
        # high-risk tool actions remain untouched.
        start_runtime = (
            request.auto_start_stage2
            if request.auto_start_stage2 is not None
            else risk_mode_value == "open_mode"
        )
        host_runs: list[HostRunRecord] = []
        resolved_handoffs: list[PentestHandoff] = []
        context_files: list[str] = []
        context_fingerprints: list[str] = []
        reusable_runs = {
            run.handoff.target.asset_id: run
            for run in active_store.list_host_runs(engagement_id)
            if run.status.value in {"prepared", "running"}
        }
        reused_run_ids: list[str] = []
        direct_host_entry = _latest_intake_is_direct_host(active_store.list_events(engagement_id))
        intake_conversation_id = runtime_conversation_id(engagement_id, "supervisor")
        for handoff_index, handoff in enumerate(built.handoffs):
            existing = reusable_runs.get(handoff.target.asset_id)
            if existing is not None:
                _ensure_host_mission_control_records(existing, actor_id=request.actor_id)
                _inherit_host_mission_context(existing, actor_id=request.actor_id)
                existing = _initialize_prepared_host_graph(
                    existing,
                    actor_id=request.actor_id,
                    reason=f"initialize prepared Host Mission graph for {existing.run_id}",
                    start_runtime=start_runtime,
                )
                context_file = active_host_scheduler.context_envelope_path(existing.run_id)
                host_runs.append(existing)
                resolved_handoffs.append(existing.handoff)
                context_files.append(str(context_file))
                context_fingerprints.append(_host_agent_context_file_fingerprint(context_file))
                reused_run_ids.append(existing.run_id)
                continue
            context_file = active_host_scheduler.context_envelope_path(handoff.run_isolation.run_namespace)
            # A concrete IP/service intake is already an authorized Stage 2
            # mission.  Promote the conversation the operator is currently in
            # to the first Host Mission instead of creating a hidden planning
            # conversation and making the user jump to a second one.  Further
            # targets remain isolated Host conversations.
            host_conversation_id = (
                intake_conversation_id
                if direct_host_entry and handoff_index == 0
                else runtime_conversation_id(
                    engagement_id,
                    "host_pentest",
                    handoff.run_isolation.run_namespace,
                )
            )
            record = active_store.create_host_run(
                HostRunRecord(
                    run_id=handoff.run_isolation.run_namespace,
                    engagement_id=engagement_id,
                    mission_id=host_mission_id(engagement_id, handoff.run_isolation.run_namespace),
                    conversation_id=host_conversation_id,
                    graph_run_id=graph_run_id_for(host_conversation_id),
                    handoff=handoff,
                    execution_backend="langgraph_agent_worker",
                    graph_entrypoint="host_context_bootstrap",
                    execution_requested=False,
                ),
                actor=request.actor_id,
            )
            _ensure_host_mission_control_records(record, actor_id=request.actor_id)
            _inherit_host_mission_context(record, actor_id=request.actor_id)
            context = _build_agent_context_response(
                engagement_id,
                AgentContextRequest(
                    agent_role="host_pentest",
                    mission_id=record.mission_id,
                    conversation_id=record.conversation_id,
                    graph_run_id=record.graph_run_id,
                    asset_ids=(handoff.target.asset_id,),
                    host_run_id=record.run_id,
                    explicit_goal=request.reason or "Start Host Pentest Agent from approved V2 handoff",
                    include_untrusted_knowledge=True,
                    include_expired_knowledge=False,
                ),
                store=active_store,
                model_config_store=active_model_config_store,
                skill_registry=active_skill_registry,
                knowledge_registry=active_knowledge_registry,
                knowledge_sql_store=active_knowledge_sql_store,
                knowledge_embedding_provider=active_knowledge_embedding_provider,
                knowledge_catalog_store=active_knowledge_catalog_store,
                tools_path=active_settings.tools_path,
                mcp_servers_path=active_mcp_connector_store.catalog_path(),
            )
            _write_host_agent_context_file(context_file, context)
            host_runs.append(record)
            resolved_handoffs.append(handoff)
            context_files.append(str(context_file))
            context_fingerprints.append(context.context_fingerprint)
            record = _initialize_prepared_host_graph(
                record,
                actor_id=request.actor_id,
                reason=f"initialize Host Mission graph for {record.run_id}",
                start_runtime=start_runtime,
            )
            host_runs[-1] = record
            final_context_fingerprint = _host_agent_context_file_fingerprint(context_file)
            if final_context_fingerprint and final_context_fingerprint != context_fingerprints[-1]:
                context_fingerprints[-1] = final_context_fingerprint
        summary_mission_id = (
            host_runs[0].mission_id if direct_host_entry and host_runs else stage1_mission_id(engagement_id)
        )
        summary_conversation_id = (
            host_runs[0].conversation_id
            if direct_host_entry and host_runs
            else runtime_conversation_id(engagement_id, "supervisor")
        )
        summary_graph_run_id = (
            host_runs[0].graph_run_id
            if direct_host_entry and host_runs
            else graph_run_id_for(summary_conversation_id)
        )
        event = active_store.append_event(
            engagement_id,
            event_type="host_runs.prepared",
            actor=request.actor_id,
            mission_id=summary_mission_id,
            conversation_id=summary_conversation_id,
            graph_run_id=summary_graph_run_id,
            payload={
                "run_ids": [record.run_id for record in host_runs],
                "handoff_ids": [record.handoff.handoff_id for record in host_runs],
                "execution_requested": start_runtime,
                "execution_backend": "langgraph_agent_worker",
                "model_provider": built.model_provider.model_dump(mode="json"),
                "agent_context_files": context_files,
                "agent_context_fingerprints": context_fingerprints,
                "reused_run_ids": reused_run_ids,
                "host_missions": [
                    {
                        "mission_id": record.mission_id,
                        "conversation_id": record.conversation_id,
                        "graph_run_id": record.graph_run_id,
                        "host_run_id": record.run_id,
                        "target": _host_stage_target_label(record),
                    }
                    for record in host_runs
                ],
            },
        )
        return HostRunPrepareResponse(
            engagement_id=engagement_id,
            target_selection=built.target_selection,
            package=built.package,
            handoffs=tuple(resolved_handoffs),
            execution_plans=tuple(
                plan
                for plan in built.execution_plans
                if plan.run_id in {record.run_id for record in host_runs}
            ),
            model_provider=built.model_provider,
            host_runs=tuple(host_runs),
            event=event,
        )
    @app.get("/engagements/{engagement_id}/host-runs", response_model=HostRunListResponse)
    def list_host_runs(engagement_id: str) -> HostRunListResponse:
        return HostRunListResponse(host_runs=active_store.list_host_runs(engagement_id))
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
