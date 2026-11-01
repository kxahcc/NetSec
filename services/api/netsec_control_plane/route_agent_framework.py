from __future__ import annotations

import threading

from fastapi import Query
from netsec_agent_framework import (
    AgentGraphRunRequest,
    AgentGraphRunResponse,
    AgentGraphSpec,
    build_host_pentest_graph_spec,
    canonical_graph_spec,
    build_netsec_v2_migration_plan,
    detect_agent_framework_stack,
    run_netsec_v2_graph,
)
from .agent_framework_bridge import (
    EngagementAgentFrameworkStateResponse,
    EngagementAgentGraphRunRequest,
    EngagementAgentGraphRunHistoryResponse,
    EngagementAgentGraphRunResponse,
    build_engagement_agent_framework_state_from_store,
    build_engagement_agent_graph_run_history_from_store,
    run_engagement_agent_graph_dry_run,
)

from typing import Any
from .app_helpers import (
    _langgraph_checkpoint_uri,
)
from .app_models import (
    AgentFrameworkOverviewResponse,
    HostStageFrameworkStateResponse,
    HostStageMaterializeRequest,
    HostStageMaterializeResponse,
    HostStageRunRequest,
    HostStageRunResponse,
    HostStageRunAgentSyncRequest,
    HostStageRunAgentSyncResponse,
)



def register_agent_framework_routes(
    app: Any,
    *,
    _build_host_stage_framework_state: Any,
    _execute_engagement_agent_graph: Any,
    _materialize_host_stage_runtime_tasks: Any,
    _run_host_stage_framework: Any,
    _sync_host_stage_run_agent: Any,
    active_knowledge_embedding_provider: Any,
    active_settings: Any,
    active_store: Any,
    model_routing_enabled: bool = False,
) -> None:
    framework_state_cache: dict[str, tuple[str, EngagementAgentFrameworkStateResponse]] = {}
    framework_state_cache_lock = threading.Lock()

    def _framework_state_signature(engagement_id: str) -> str:
        reader = getattr(active_store, "event_ledger_signature", None)
        if not callable(reader):
            return ""
        try:
            event_count, latest_sequence = reader(engagement_id)
            return f"{int(event_count)}:{int(latest_sequence)}"
        except Exception:  # noqa: BLE001 - cache is optional; exact reads still work
            return ""

    @app.get("/agent-framework", response_model=AgentFrameworkOverviewResponse)
    def agent_framework_overview() -> AgentFrameworkOverviewResponse:
        return AgentFrameworkOverviewResponse(
            status=detect_agent_framework_stack(),
            graph=canonical_graph_spec(),
            host_graph=build_host_pentest_graph_spec(),
            migration_plan=build_netsec_v2_migration_plan(),
        )
    @app.post("/agent-framework/graph:dry-run", response_model=AgentGraphRunResponse)
    def dry_run_agent_framework_graph(request: AgentGraphRunRequest) -> AgentGraphRunResponse:
        return run_netsec_v2_graph(request.model_copy(update={"dry_run": True}))
    @app.get("/agent-framework/host-graph", response_model=AgentGraphSpec)
    def host_pentest_agent_framework_graph() -> AgentGraphSpec:
        return build_host_pentest_graph_spec()
    @app.get(
        "/engagements/{engagement_id}/agent-framework/state",
        response_model=EngagementAgentFrameworkStateResponse,
    )
    def get_engagement_agent_framework_state(engagement_id: str) -> EngagementAgentFrameworkStateResponse:
        signature = _framework_state_signature(engagement_id)
        if signature:
            with framework_state_cache_lock:
                cached = framework_state_cache.get(engagement_id)
                if cached is not None and cached[0] == signature:
                    return cached[1]
        state = build_engagement_agent_framework_state_from_store(
            active_store,
            engagement_id,
            embedding_provider=active_knowledge_embedding_provider,
            model_routing_enabled=model_routing_enabled,
        )
        if signature:
            with framework_state_cache_lock:
                framework_state_cache[engagement_id] = (signature, state)
                if len(framework_state_cache) > 64:
                    for key in list(framework_state_cache)[:32]:
                        framework_state_cache.pop(key, None)
        return state
    @app.get(
        "/engagements/{engagement_id}/agent-framework/runs",
        response_model=EngagementAgentGraphRunHistoryResponse,
    )
    def get_engagement_agent_framework_runs(
        engagement_id: str,
        limit: int = Query(default=20, ge=1, le=200),
    ) -> EngagementAgentGraphRunHistoryResponse:
        return build_engagement_agent_graph_run_history_from_store(active_store, engagement_id, limit=limit)
    @app.post(
        "/engagements/{engagement_id}/agent-framework/graph:dry-run",
        response_model=EngagementAgentGraphRunResponse,
    )
    def dry_run_engagement_agent_framework_graph(
        engagement_id: str,
        request: EngagementAgentGraphRunRequest,
    ) -> EngagementAgentGraphRunResponse:
        return run_engagement_agent_graph_dry_run(
            active_store,
            engagement_id,
            request,
            checkpoint_uri=_langgraph_checkpoint_uri(active_settings),
            model_routing_enabled=model_routing_enabled,
        )
    @app.post(
        "/engagements/{engagement_id}/agent-framework/graph:run",
        response_model=EngagementAgentGraphRunResponse,
    )
    def run_engagement_agent_framework_graph(
        engagement_id: str,
        request: EngagementAgentGraphRunRequest,
    ) -> EngagementAgentGraphRunResponse:
        return _execute_engagement_agent_graph(engagement_id, request)
    @app.get(
        "/engagements/{engagement_id}/host-runs/{run_id}/agent-framework/state",
        response_model=HostStageFrameworkStateResponse,
    )
    def get_host_stage_framework_state(
        engagement_id: str,
        run_id: str,
    ) -> HostStageFrameworkStateResponse:
        return _build_host_stage_framework_state(engagement_id, run_id)
    @app.post(
        "/engagements/{engagement_id}/host-runs/{run_id}/agent-framework:materialize",
        response_model=HostStageMaterializeResponse,
    )
    def materialize_host_stage_framework_tasks(
        engagement_id: str,
        run_id: str,
        request: HostStageMaterializeRequest,
    ) -> HostStageMaterializeResponse:
        return _materialize_host_stage_runtime_tasks(
            engagement_id=engagement_id,
            run_id=run_id,
            actor_id=request.actor_id,
            include_completed=request.include_completed,
            include_terminal_nodes=request.include_terminal_nodes,
            reason=request.reason,
        )
    @app.post(
        "/engagements/{engagement_id}/host-runs/{run_id}/agent-framework:sync-run-agent",
        response_model=HostStageRunAgentSyncResponse,
    )
    def sync_host_stage_run_agent(
        engagement_id: str,
        run_id: str,
        request: HostStageRunAgentSyncRequest,
    ) -> HostStageRunAgentSyncResponse:
        return _sync_host_stage_run_agent(
            engagement_id=engagement_id,
            run_id=run_id,
            request=request,
        )
    @app.post(
        "/engagements/{engagement_id}/host-runs/{run_id}/agent-framework:run",
        response_model=HostStageRunResponse,
    )
    def run_host_stage_framework(
        engagement_id: str,
        run_id: str,
        request: HostStageRunRequest,
    ) -> HostStageRunResponse:
        return _run_host_stage_framework(
            engagement_id=engagement_id,
            run_id=run_id,
            request=request,
        )
