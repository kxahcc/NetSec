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
from .subagent_parallel import (
    SubagentFanoutPolicy,
    build_subagent_fanout_requests_from_channels,
    dispatched_fanout_categories,
)
from .class_vocabulary import class_alias
from .runner_helpers import l2_required_categories

from typing import Any
from .app_helpers import (
    _host_run_capability_probe_pass,
    _host_stage_attack_channels,
    _require_configured_model_role,
)
from .app_models import (
    HostRunCancelRequest,
    HostRunCancelResponse,
    HostRunEvidenceSyncListResponse,
    HostRunEvidenceSyncRequest,
    HostRunListResponse,
    HostRunRecoveryApiResponse,
    HostRunResumeRequest,
    HostRunResumeResponse,
    HostRunStartRequest,
    HostRunStartResponse,
)



def _category_fanout_profile(category: str) -> str:
    """Map a workspace channel category to a registered subagent profile."""
    value = str(category or "").strip().lower()
    rules = (
        (("sqli", "sql"), "sql_injection_validator"),
        (("xss", "javascript"), "xss_validator"),
        (("command", "exec"), "command_injection_validator"),
        (("upload",), "file_upload_validator"),
        (("path_traversal", "traversal", "lfi", "file_inclusion"), "path_traversal_validator"),
        (("csrf",), "csrf_validator"),
        (("idor", "access", "authz", "authorization"), "web_access_control_validator"),
        (("setup",), "web_surface_prober"),
        (("brute", "credential", "captcha", "weak_session"), "access_strategy_researcher"),
        (("auth",), "access_strategy_researcher"),
        (("info_disclosure", "autoindex", "security_misconfiguration", "content_discovery", "phpinfo", "config", "directory"), "web_surface_prober"),
    )
    for tokens, profile in rules:
        if any(token in value for token in tokens):
            return profile
    return "web_validation_generalist"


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
    active_subagent_fanout_policy: Any,
    execution_core_registry: Any,
    store: Any,
) -> None:
    @app.post("/engagements/{engagement_id}/subagent-fanout:plan")
    def plan_subagent_fanout(
        engagement_id: str,
        parent_agent_id: str = Query(default=""),
        actor_id: str = Query(default="embedded_agent_worker"),
    ) -> dict[str, Any]:
        """Return per-channel validator spawn requests (deterministic, idempotent).

        The plan is pure: it groups unresolved fan-out-worthy channels by
        category and renders payloads for the canonical
        ``/agent-graph/agents`` spawn route, which the embedded daemon then
        dispatches.  Scope/risk come from the engagement so a spawned validator
        inherits the run's envelope, and ``parent_agent_id`` defaults to the
        Host run agent of the first run that contributed channels.
        """

        engagement = active_store.get_engagement(engagement_id)
        policy = (
            active_subagent_fanout_policy
            if isinstance(active_subagent_fanout_policy, SubagentFanoutPolicy)
            else SubagentFanoutPolicy()
        )
        events = active_store.list_events(engagement_id)
        event_dicts = [
            event.model_dump(mode="json") if hasattr(event, "model_dump") else dict(event)
            for event in events
        ]
        dispatched = dispatched_fanout_categories(event_dicts)
        host_runs = active_store.list_host_runs(engagement_id)
        channels = [
            channel
            for host_run in host_runs
            for channel in _host_stage_attack_channels(host_run, events, store=active_store)
        ]
        scope_snapshot_id = str(getattr(engagement.scope_snapshot, "snapshot_id", "") or "")
        risk_mode = str(getattr(getattr(engagement.scope_snapshot, "risk_mode", ""), "value", "") or "")
        scope_objectives = str(getattr(engagement.scope_snapshot, "objectives", "") or "")
        allowed_categories = (
            frozenset(
                class_alias(category)
                for category in l2_required_categories(scope_objectives)
            )
            if scope_objectives
            else None
        )
        requests = build_subagent_fanout_requests_from_channels(
            channels,
            policy=policy,
            profile_resolver=_category_fanout_profile,
            dispatched_categories=dispatched,
            allowed_categories=allowed_categories,
            parent_agent_id=parent_agent_id,
            scope_snapshot_id=scope_snapshot_id,
            risk_mode=risk_mode,
            actor_id=actor_id,
        )
        return {
            "engagement_id": engagement_id,
            "policy": {
                "min_channels": policy.min_channels,
                "max_groups": policy.max_groups,
                "allowed_categories": (
                    sorted(allowed_categories) if allowed_categories is not None else []
                ),
            },
            "parent_agent_id": parent_agent_id,
            "scope_snapshot_id": scope_snapshot_id,
            "risk_mode": risk_mode,
            "channel_count": len(channels),
            "request_count": len(requests),
            "requests": list(requests),
        }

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
                reason="activate_host_mission_graph",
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
        execution_core_registry.cancel(
            run_id,
            reason=request.reason or "operator cancelled Host run",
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
            reason="resume_host_mission_from_checkpoint",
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
