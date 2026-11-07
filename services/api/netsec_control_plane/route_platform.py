from __future__ import annotations

import os
import threading
from datetime import datetime
from pathlib import Path
from typing import Any
from fastapi import Query, Request
from fastapi.responses import RedirectResponse
from netsec_skill_service import SkillStatus
from netsec_v2_contracts import (
    AssetType,
    ContractViolation,
)
from .agent_framework_bridge import (
    EngagementAgentGraphRunRequest,
    EngagementAgentGraphRunResponse,
)
from .agent_runtime import (
    AgentRuntimePlanRequest,
)
from .missions import record_primary_lane_creation
from .gate_policy import may_auto_approve_candidates
from .interactions import (
    InteractionPollRequest,
    InteractionPollResponse,
    InteractionStartRequest,
    InteractionStartResponse,
    InteractionStatusResponse,
)
from .external_policy import load_model_pricing
from .event_emitter import emit_control_plane_event
from .context_planner import _required_tool_ids
from .flow_eval import FlowEvalRequest, FlowEvalResponse, run_flow_eval_scenario
from .retention import RetentionPolicy, run_retention
from .auth import auth_required, auth_role, auth_token
from .local_model_discovery import discover_local_openai_compatible_endpoints
from .mission_identity import (
    graph_run_id_for,
    graph_thread_id_for,
    runtime_conversation_id,
    stage1_mission_id,
)
from .operator_intake import (
    OperatorIntakeAmendRequest,
    OperatorIntakeAmendResponse,
    OperatorIntakeCommitRequest,
)
from .probe_spec_registry import (
    merged_probe_specs,
    probe_spec_execution_mode,
)
from .probe_specs import CLASS_PROBE_SPECS
from .runtime_status import control_plane_contract, process_memory_snapshot
from .tool_capabilities import (
    AgentToolCapabilityCatalog,
    AgentToolCatalogRequest,
    PlatformToolInventoryResponse,
    build_agent_tool_catalog,
    build_platform_tool_inventory,
)
from .app_helpers import (
    _build_flow_state,
    _build_operator_intake_plan_for_control_plane,
    _interaction_public_host,
    _websocket_transport_supported,
)
from .app_models import (
    AssetIngestionResponse,
    EngagementResponse,
    HandoffPreviewRequest,
    OperatorIntakeCommitResponse,
)




def _interaction_enabled(server: Any) -> bool:
    """Whether an out-of-band listener is actually accepting connections."""

    if server is None:
        return False
    try:
        return bool(server.snapshot().get("enabled"))
    except Exception:  # noqa: BLE001 - health must answer even when a listener is broken
        return False


def _interaction_error(server: Any) -> str:
    if server is None:
        return ""
    try:
        return str(server.snapshot().get("error") or "")
    except Exception:  # noqa: BLE001 - see above
        return ""


def register_platform_routes(
    app: Any,
    *,
    _agent_worker_status_snapshot: Any,
    _apply_operator_intake_amendment: Any,
    _audit_governance: Any,
    _cancel_host_runtime_tasks: Any,
    _complete_host_runtime_start_coordination_tasks: Any,
    _execute_engagement_agent_graph: Any,
    _require_admin: Any,
    _run_host_stage_framework: Any,
    _tenant_owner_from_request: Any,
    active_config_snapshot_store: Any,
    active_host_scheduler: Any,
    active_knowledge_catalog_store: Any,
    active_mcp_connector_store: Any,
    active_model_config_store: Any,
    active_settings: Any,
    active_skill_draft_store: Any,
    active_skill_registry: Any,
    active_store: Any,
    cached_operator_intake_plan: Any,
    current_engagement_agent_runtime: Any,
    current_mission_projection: Any,
    dns_interaction_server: Any,
    interaction_server: Any,
    interaction_store: Any,
    ldap_interaction_server: Any,
    materialize_engagement_agent_runtime_plan: Any,
    model_stream_lock: Any,
    model_stream_store: Any,
    prepare_host_runs: Any,
) -> None:
    @app.post("/interactions:start", response_model=InteractionStartResponse)
    def start_interaction(request: InteractionStartRequest) -> InteractionStartResponse:
        if interaction_server is None:
            raise ContractViolation(
                "interaction callback channel is disabled; enable interaction_callback in launch settings."
            )
        token, callback_url, expires_at = interaction_store.start(
            purpose=request.purpose,
            ttl_seconds=request.ttl_seconds,
            public_base_url=active_settings.interaction_callback_public_url,
        )
        ldap_host = _interaction_public_host(
            active_settings.interaction_callback_public_url,
            active_settings.interaction_callback_host,
        )
        return InteractionStartResponse(
            token=token,
            callback_url=callback_url,
            ldap_callback_url=(
                f"ldap://{ldap_host}:{active_settings.interaction_callback_ldap_port}/{token}"
                if ldap_interaction_server is not None
                else ""
            ),
            dns_callback_domain=(
                f"{token}.{active_settings.interaction_callback_dns_domain.strip().lstrip('.')}"
                if active_settings.interaction_callback_dns_domain.strip()
                else ""
            ),
            expires_at=expires_at.isoformat(),
            purpose=request.purpose,
        )
    @app.post("/interactions:poll", response_model=InteractionPollResponse)
    def poll_interaction(request: InteractionPollRequest) -> InteractionPollResponse:
        after = None
        if request.after:
            try:
                after = datetime.fromisoformat(request.after.replace("Z", "+00:00"))
            except ValueError:
                after = None
        entry, records = interaction_store.poll(request.token, after=after)
        if entry is None:
            return InteractionPollResponse(token=request.token, found=False)
        return InteractionPollResponse(
            token=request.token,
            found=True,
            expires_at=entry.expires_at.isoformat(),
            purpose=entry.purpose,
            records=tuple(record.to_dict() for record in records),
        )
    @app.get("/interactions:status", response_model=InteractionStatusResponse)
    def interaction_status() -> InteractionStatusResponse:
        snapshot = interaction_server.snapshot() if interaction_server is not None else {
            "enabled": False,
            "host": active_settings.interaction_callback_host,
            "port": active_settings.interaction_callback_port,
        }
        dns_snapshot = (
            dns_interaction_server.snapshot()
            if dns_interaction_server is not None
            else {
                "enabled": False,
                "host": active_settings.interaction_callback_host,
                "port": active_settings.interaction_callback_dns_port,
            }
        )
        ldap_snapshot = (
            ldap_interaction_server.snapshot()
            if ldap_interaction_server is not None
            else {
                "enabled": False,
                "host": active_settings.interaction_callback_host,
                "port": active_settings.interaction_callback_ldap_port,
            }
        )
        snapshot_error = str(snapshot.pop("error", "") or "")
        return InteractionStatusResponse(
            **snapshot,
            ldap_enabled=bool(ldap_snapshot.get("enabled")),
            ldap_port=int(ldap_snapshot.get("port") or active_settings.interaction_callback_ldap_port),
            ldap_error=str(ldap_snapshot.get("error") or ""),
            dns_enabled=bool(dns_snapshot.get("enabled")),
            dns_domain=active_settings.interaction_callback_dns_domain,
            dns_port=int(dns_snapshot.get("port") or active_settings.interaction_callback_dns_port),
            error=snapshot_error,
            dns_error=str(dns_snapshot.get("error") or ""),
        )
    @app.get("/health")
    def health() -> dict[str, Any]:
        contract = control_plane_contract()
        daemon_snapshot = _agent_worker_status_snapshot()
        return {
            "schema_version": "netsec.control_plane_health/2",
            **contract.model_dump(mode="json"),
            "status": "ok",
            # Which code is actually running.  Merging a fix into the checkout
            # does not load it into a running process, and without this the
            # difference is invisible -- an acceptance run was once recorded
            # against a process that predated every fix by hours.  Any run
            # report must assert this matches the intended HEAD.
            "build": {
                "commit": os.environ.get("NETSEC_BUILD_COMMIT", ""),
                "started_at": os.environ.get("NETSEC_BUILD_TIME", ""),
                "checkout_head": os.environ.get("NETSEC_CHECKOUT_HEAD", ""),
            },
            "host": active_settings.host,
            "port": active_settings.port,
            "auth_enabled": active_settings.auth_enabled,
            "websocket_supported": _websocket_transport_supported(),
            "sse_supported": True,
            "agent_worker_mode": active_settings.agent_worker_mode,
            # The out-of-band listeners are a capability, and a capability that failed to bind
            # used to be invisible: /health said "ok" while /interactions:status said
            # "Address already in use", so a restarted control plane could spend a whole run
            # without SSRF / blind-XSS / JNDI callbacks and nothing said so.
            "interactions": {
                "http_enabled": _interaction_enabled(interaction_server),
                "ldap_enabled": _interaction_enabled(ldap_interaction_server),
                "dns_enabled": _interaction_enabled(dns_interaction_server),
                "errors": [
                    str(error)
                    for error in (
                        _interaction_error(interaction_server),
                        _interaction_error(ldap_interaction_server),
                        _interaction_error(dns_interaction_server),
                    )
                    if error
                ],
            },
            "agent_worker": {
                "mode": active_settings.agent_worker_mode,
                "status": daemon_snapshot.get("status"),
                "online": bool(daemon_snapshot.get("online")),
                "poll_count": int(daemon_snapshot.get("poll_count") or 0),
                "active_run_count": int(daemon_snapshot.get("active_run_count") or 0),
                "active_lane_count": int(daemon_snapshot.get("active_lane_count") or 0),
                "free_slots": int(daemon_snapshot.get("free_slots") or 0),
                "has_ready": bool(daemon_snapshot.get("has_ready")),
                "claimed_task_ids": list(daemon_snapshot.get("claimed_task_ids") or ()),
                "overdue_worker_ids": list(daemon_snapshot.get("overdue_worker_ids") or ()),
                "last_error": str(daemon_snapshot.get("last_error") or ""),
                "last_poll_at": str(daemon_snapshot.get("last_poll_at") or ""),
            },
            "process_memory": process_memory_snapshot(),
        }
    @app.post("/flow-evals:run", response_model=FlowEvalResponse)
    def run_flow_eval(request: FlowEvalRequest) -> FlowEvalResponse:
        return run_flow_eval_scenario(request)
    @app.get("/model-discovery")
    def discover_local_models(
        timeout_seconds: float = Query(default=2.0, ge=0.5, le=10.0),
    ) -> dict[str, Any]:
        endpoints = discover_local_openai_compatible_endpoints(timeout_seconds=timeout_seconds)
        return {
            "schema_version": "netsec.model_discovery/1",
            "endpoint_count": len(endpoints),
            "endpoints": list(endpoints),
        }
    @app.get("/model-pricing")
    def model_pricing_catalog() -> dict[str, Any]:
        """Expose the reviewed LLM pricing baseline so the Web model picker
        stays in sync with the attribution rates used by the dashboards.

        Each entry is normalized for consumers: ``status`` defaults to
        ``current`` and missing input/output/cache_hit rates are completed
        with provider family then document defaults, so the picker can rely
        on a single effective catalog without duplicating fallback logic.
        """
        pricing = load_model_pricing()
        models = pricing.get("models") if isinstance(pricing.get("models"), dict) else {}
        families = pricing.get("provider_family") if isinstance(pricing.get("provider_family"), dict) else {}
        default = pricing.get("default") if isinstance(pricing.get("default"), dict) else {}

        def _normalized(name: str, entry: dict[str, Any]) -> dict[str, Any]:
            out = {"model": name, **entry}
            out.setdefault("status", "current")
            family = families.get(str(out.get("family") or "")) or {}
            for key in ("input", "output", "cache_hit"):
                value = out.get(key)
                if value is None:
                    value = family.get(key)
                if value is None:
                    value = default.get(key)
                if value is not None:
                    out[key] = value
            return out

        return {
            "schema_version": "netsec.model_pricing/1",
            "currency": str(pricing.get("currency") or "USD"),
            "unit": str(pricing.get("unit") or "per_1m_tokens"),
            "default": pricing.get("default") or {},
            "provider_family": pricing.get("provider_family") or {},
            # Only the active catalog is exposed; retired/legacy entries stay
            # in the archive for historical cost attribution and never reach
            # the Web picker.
            "models": [
                _normalized(name, dict(entry))
                for name, entry in sorted(models.items())
                if isinstance(entry, dict) and entry.get("status", "current") == "current"
            ],
        }
    @app.get("/", include_in_schema=False)
    def operator_console_root() -> RedirectResponse:
        return RedirectResponse(url="/app/")
    @app.post("/operator-intake:amend", response_model=OperatorIntakeAmendResponse)
    def amend_operator_intake(request: OperatorIntakeAmendRequest) -> OperatorIntakeAmendResponse:
        response, _event = _apply_operator_intake_amendment(request)
        return response
    @app.post("/operator-intake:commit", response_model=OperatorIntakeCommitResponse)
    def commit_operator_intake(
        request: OperatorIntakeCommitRequest,
        http_request: Request,
    ) -> OperatorIntakeCommitResponse:
        plan = cached_operator_intake_plan(request.plan_id, request)
        if plan is None:
            plan = _build_operator_intake_plan_for_control_plane(
                request,
                model_config_store=active_model_config_store,
                skill_registry=active_skill_registry,
                knowledge_catalog_store=active_knowledge_catalog_store,
                stream_id=request.stream_id,
                stream_store=model_stream_store,
                stream_lock=model_stream_lock,
            )
        if plan.blockers:
            raise ContractViolation("operator intake cannot be committed: " + "; ".join(plan.blockers))
        enabled_skill_names = {skill.name for skill in active_skill_registry.list_skills(statuses=(SkillStatus.APPROVED,))}
        unknown_skill_refs = tuple(ref for ref in request.skill_refs if ref not in enabled_skill_names)
        if unknown_skill_refs:
            raise ContractViolation(
                "Only enabled approved Skills can be attached before task start: " + ", ".join(unknown_skill_refs)
            )
        owner, _is_admin = _tenant_owner_from_request(http_request)
        record = active_store.create_engagement(plan.engagement_request, owner_user_id=owner)
        # The primary lane's start is a record, not something a reader has to derive from
        # whichever session happened to be materialised first (see the helper's own note).
        record_primary_lane_creation(active_store, engagement=record, actor=request.actor_id)
        ingestion_response: AssetIngestionResponse | None = None
        if request.seed_candidate_assets and plan.initial_discoveries:
            ingestion = active_store.ingest_discovered_assets(
                record.engagement_id,
                plan.initial_discoveries,
                actor=request.actor_id,
            )
            if may_auto_approve_candidates(plan.engagement_request) and ingestion.assets:
                active_store.approve_assets(
                    record.engagement_id,
                    tuple(asset.asset_id for asset in ingestion.assets),
                    actor_id=request.actor_id,
                    reason="auto approve operator-authorized explicit intake targets",
                    basis="platform_auto",
                )
            ingestion_response = AssetIngestionResponse(
                engagement_id=ingestion.engagement_id,
                assets=ingestion.assets,
                boundary_assessments=tuple(item.model_dump(mode="json") for item in ingestion.boundary_assessments),
                event=ingestion.event,
            )
        event = emit_control_plane_event(active_store,
            record.engagement_id,
            event_type="operator_intake.committed",
            actor=request.actor_id,
            mission_id=stage1_mission_id(record.engagement_id),
            conversation_id=runtime_conversation_id(record.engagement_id, "supervisor"),
            graph_run_id=graph_run_id_for(runtime_conversation_id(record.engagement_id, "supervisor")),
            payload={
                "schema_version": plan.schema_version,
                "plan_id": plan.plan_id,
                "plan": plan.model_dump(mode="json"),
                "operator_message": plan.normalized_goal,
                "message_hash": plan.message_hash,
                "start_phase": plan.start_phase,
                "inferred_intent": plan.inferred_intent,
                "target_count": len(plan.targets),
                "seed_candidate_assets": request.seed_candidate_assets,
                "seeded_candidate_count": len(ingestion_response.assets) if ingestion_response else 0,
                "run_initial_discovery_requested": request.run_initial_discovery,
                "next_actions": list(plan.next_actions),
                "warnings": list(plan.warnings),
            },
        )
        runtime_plan = materialize_engagement_agent_runtime_plan(
            record.engagement_id,
            AgentRuntimePlanRequest(
                actor_id=request.actor_id,
                include_supervisor=True,
                include_completed=False,
                worker_kinds=("supervisor",),
                max_tasks=1,
                reason="create the product Mission/Conversation root before authoritative graph launch",
            ),
        )
        conversation_id = runtime_conversation_id(record.engagement_id, "supervisor")
        if request.skill_refs:
            emit_control_plane_event(active_store,
                record.engagement_id,
                event_type="agent_context.skills_selected",
                actor=request.actor_id,
                mission_id=stage1_mission_id(record.engagement_id),
                conversation_id=conversation_id,
                graph_run_id=graph_run_id_for(conversation_id),
                payload={
                    "schema_version": "netsec.mission_skill_selection/1",
                    "mission_id": stage1_mission_id(record.engagement_id),
                    "conversation_id": conversation_id,
                    "skill_refs": list(request.skill_refs),
                    "loaded_skill_refs": list(request.skill_refs),
                    "reason": "Operator attached Skills before authoritative Agent execution started.",
                },
            )

        confirmed_seed_asset_ids: tuple[str, ...] = ()
        direct_target_asset_ids: tuple[str, ...] = ()
        if plan.start_phase == "host_pentest_direct_review" and ingestion_response is not None:
            # Confirming an explicit IP/service plan is the operator's
            # authorization for exactly those concrete targets.  Promote only
            # the intake seed facts; discoveries outside this immutable set
            # remain candidates and can never hitchhike into Stage 2.
            confirmed_seed_asset_ids = tuple(
                asset.asset_id
                for asset in ingestion_response.assets
                if asset.asset_type in {AssetType.IP, AssetType.SERVICE}
            )
            if confirmed_seed_asset_ids:
                active_store.approve_assets(
                    record.engagement_id,
                    confirmed_seed_asset_ids,
                    actor_id=request.actor_id,
                    reason=f"operator confirmed direct Host intake plan {plan.plan_id}",
                )
                service_target_ids = tuple(
                    asset.asset_id
                    for asset in ingestion_response.assets
                    if asset.asset_type is AssetType.SERVICE
                )
                direct_target_asset_ids = service_target_ids or tuple(
                    asset.asset_id
                    for asset in ingestion_response.assets
                    if asset.asset_type is AssetType.IP
                )
                active_store.select_targets(
                    record.engagement_id,
                    direct_target_asset_ids,
                    actor_id=request.actor_id,
                    reason=f"operator confirmed direct Host targets in intake plan {plan.plan_id}",
                )
                prepare_host_runs(
                    record.engagement_id,
                    HandoffPreviewRequest(
                        asset_ids=direct_target_asset_ids,
                        actor_id=request.actor_id,
                        reason=f"operator confirmed direct Host Mission from intake plan {plan.plan_id}",
                        risk_mode=record.scope_snapshot.risk_mode,
                    ),
                )

        graph_execution: EngagementAgentGraphRunResponse | None = None
        agent_worker: dict[str, Any] | None = None
        graph_start_error = ""
        direct_host_graph_not_required = bool(direct_target_asset_ids)
        if request.run_initial_discovery and not direct_host_graph_not_required:
            # Intake accepts a long natural-language plan, while the graph
            # contract intentionally bounds its explicit goal.  A 8000-char
            # intake message previously reached this constructor unchanged and
            # returned HTTP 500 after the engagement had already been created.
            graph_goal = str(request.objectives or plan.normalized_goal).strip()
            if len(graph_goal) > 1200:
                graph_goal = graph_goal[:1197].rstrip() + "..."
            graph_request = EngagementAgentGraphRunRequest(
                actor_id=request.actor_id,
                explicit_goal=graph_goal,
                max_nodes=24,
                require_langgraph=True,
                mission_id=stage1_mission_id(record.engagement_id),
                conversation_id=conversation_id,
                graph_run_id=graph_run_id_for(conversation_id),
                graph_thread_id=graph_thread_id_for(conversation_id),
                handler_mode="production_plan",
                reason=f"operator confirmed intake plan {plan.plan_id}; start authoritative Agent graph",
            )
            if request.wait_for_graph:
                try:
                    graph_execution = _execute_engagement_agent_graph(record.engagement_id, graph_request)
                    if (
                        graph_execution.graph_run.backend == "langgraph"
                        and graph_execution.graph_run.status in {"completed", "interrupted"}
                    ):
                        agent_worker = _agent_worker_status_snapshot()
                    elif graph_execution.graph_run.backend != "langgraph":
                        graph_start_error = next(
                            (
                                note
                                for note in graph_execution.graph_run.notes
                                if "unavailable" in note.lower() or "install" in note.lower()
                            ),
                            f"Agent graph backend is {graph_execution.graph_run.backend}.",
                        )
                except Exception as exc:
                    graph_start_error = str(exc) or exc.__class__.__name__
                    emit_control_plane_event(active_store,
                        record.engagement_id,
                        event_type="agent_framework.graph_start_failed",
                        actor="agent_runtime",
                        mission_id=stage1_mission_id(record.engagement_id),
                        conversation_id=conversation_id,
                        graph_run_id=graph_run_id_for(conversation_id),
                        payload={
                            "plan_id": plan.plan_id,
                            "error": graph_start_error,
                            "error_type": exc.__class__.__name__,
                            "retryable": True,
                        },
                    )
            else:
                # The graph may include model calls and tool-loop work. Running
                # it in this request kept the UI in a global loading state and
                # prevented the event feed from showing work already happening.
                # Persist the queue marker before returning, then let a daemon
                # thread perform the same authoritative graph path.
                emit_control_plane_event(active_store,
                    record.engagement_id,
                    event_type="agent_framework.graph_start_queued",
                    actor="agent_runtime",
                    mission_id=stage1_mission_id(record.engagement_id),
                    conversation_id=conversation_id,
                    graph_run_id=graph_run_id_for(conversation_id),
                    payload={
                        "plan_id": plan.plan_id,
                        "handler_mode": graph_request.handler_mode,
                        "reason": graph_request.reason,
                        "status": "queued",
                    },
                )

                def run_initial_graph() -> None:
                    try:
                        _execute_engagement_agent_graph(record.engagement_id, graph_request)
                    except Exception as exc:  # noqa: BLE001 - durable event is the user-visible failure path.
                        error = str(exc) or exc.__class__.__name__
                        emit_control_plane_event(active_store,
                            record.engagement_id,
                            event_type="agent_framework.graph_start_failed",
                            actor="agent_runtime",
                            mission_id=stage1_mission_id(record.engagement_id),
                            conversation_id=conversation_id,
                            graph_run_id=graph_run_id_for(conversation_id),
                            payload={
                                "plan_id": plan.plan_id,
                                "error": error,
                                "error_type": exc.__class__.__name__,
                                "retryable": True,
                            },
                        )

                threading.Thread(
                    target=run_initial_graph,
                    name=f"agent-graph:{record.engagement_id}",
                    daemon=True,
                ).start()
        try:
            model_provider = active_model_config_store.get_role_status("host_pentest")
        except ValueError:
            model_provider = None
        flow_state = _build_flow_state(
            record.engagement_id,
            assets=active_store.list_assets(record.engagement_id),
            assessment=active_store.get_web_assessment(record.engagement_id),
            host_runs=active_store.list_host_runs(record.engagement_id),
            model_provider=model_provider,
            events=active_store.list_events(record.engagement_id),
        )
        return OperatorIntakeCommitResponse(
            plan=plan,
            engagement=EngagementResponse(
                engagement_id=record.engagement_id,
                scope_snapshot=record.scope_snapshot,
                created_at=record.created_at,
            ),
            mission_id=stage1_mission_id(record.engagement_id),
            conversation_id=conversation_id,
            ingestion=ingestion_response,
            flow_state=flow_state,
            event=event,
            run_initial_discovery_requested=request.run_initial_discovery,
            runtime_plan=runtime_plan,
            graph_execution=graph_execution,
            agent_worker=agent_worker,
            confirmed_seed_asset_ids=confirmed_seed_asset_ids,
            graph_start_error=graph_start_error,
            # ``wait_for_graph=false`` runs the same graph in a daemon thread
            # (agent_framework.graph_start_queued), so "started" means "a graph
            # run was launched", not "this request awaited it".
            graph_started=bool(
                request.run_initial_discovery
                and not graph_start_error
                and not direct_host_graph_not_required
            ),
            graph_start_skipped_reason=(
                graph_start_error
                if graph_start_error
                else (
                    "direct_host_entry: the Host Mission graph is already running; "
                    "the global Stage 1 graph was not started"
                )
                if direct_host_graph_not_required
                else ""
                if request.run_initial_discovery
                else (
                    "run_initial_discovery=false: no authoritative graph was started; "
                    "the worker pool will start it once the pool is enabled"
                )
            ),
        )
    @app.post("/agent-tools:inspect", response_model=AgentToolCapabilityCatalog)
    def inspect_agent_tools(request: AgentToolCatalogRequest) -> AgentToolCapabilityCatalog:
        agent_role = "supervisor" if request.agent_role == "auto" else request.agent_role
        if agent_role not in {"supervisor", "web_asset_intelligence", "host_pentest"}:
            agent_role = "supervisor"
        return build_agent_tool_catalog(
            agent_role=agent_role,
            current_phase=request.current_phase or "report",
            tools_path=request.tools_path or active_settings.tools_path,
            mcp_servers_path=request.mcp_servers_path or active_mcp_connector_store.catalog_path(),
            allowed_tool_groups=request.allowed_tool_groups,
            blocked_tool_groups=request.blocked_tool_groups,
            max_tools=request.max_tools,
            include_hidden=request.include_hidden,
            include_unregistered=request.include_unregistered,
            required_tool_ids=_required_tool_ids(agent_role, request.current_phase or "report"),
        )
    @app.get("/tool-inventory", response_model=PlatformToolInventoryResponse)
    def platform_tool_inventory(
        refresh: bool = Query(default=False, description="Re-scan PATH and helper locations before returning inventory."),
    ) -> PlatformToolInventoryResponse:
        return build_platform_tool_inventory(
            tools_path=active_settings.tools_path,
            mcp_servers_path=active_mcp_connector_store.catalog_path(),
            mcp_runtime_store_path=str(active_mcp_connector_store.config_path),
            force_refresh=refresh,
        )
    @app.get("/probe-specs")
    def list_probe_specs() -> dict[str, Any]:
        specs = merged_probe_specs()
        rows: dict[str, dict[str, Any]] = {}
        for spec_key, spec in specs.items():
            row = dict(spec)
            row["execution_mode"] = probe_spec_execution_mode(spec, spec_key=spec_key)
            row["builtin"] = spec_key in CLASS_PROBE_SPECS
            rows[spec_key] = row
        return {"specs": rows, "count": len(rows)}
    @app.post("/retention:run")
    def run_retention_route(
        dry_run: bool = Query(default=True),
        artifacts_ttl_days: int = Query(default=30, ge=1, le=3650),
        backups_ttl_days: int = Query(default=14, ge=1, le=3650),
    ) -> dict[str, Any]:
        _require_admin()
        engagement_id = "system"
        return run_retention(
            Path.cwd(),
            active_store,
            engagement_id,
            policy=RetentionPolicy(
                artifacts_ttl_days=artifacts_ttl_days,
                backups_ttl_days=backups_ttl_days,
                dry_run=dry_run,
            ),
            audit=lambda event_type, payload: _audit_governance(event_type, payload),
            skip_store_event=True,
        )
    @app.get("/config/audit")
    def list_config_audit() -> dict[str, Any]:
        return {"snapshots": list(active_config_snapshot_store.list())}
    @app.post("/config/audit/{snapshot_id}:rollback")
    def rollback_config_snapshot(snapshot_id: str) -> dict[str, Any]:
        _require_admin()
        try:
            result = active_config_snapshot_store.rollback(snapshot_id)
        except FileNotFoundError as exc:
            raise ContractViolation(str(exc)) from exc
        _audit_governance("config.rolled_back", result)
        return result
    @app.get("/auth/status")
    def auth_status() -> dict[str, Any]:
        return {
            "auth_required": auth_required(),
            "auth_token_configured": bool(auth_token()),
            "role": auth_role(),
        }
