from __future__ import annotations

import threading

from fastapi import HTTPException, Query
from netsec_agent_framework import (
    AgentGraphRunRequest,
    AgentGraphRunResponse,
    AgentGraphSpec,
    build_host_target_agent_loop_graph_spec,
    canonical_graph_spec,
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
)



def register_agent_framework_routes(
    app: Any,
    *,
    _execute_engagement_agent_graph: Any,
    active_knowledge_embedding_provider: Any,
    active_settings: Any,
    active_store: Any,
    model_routing_enabled: bool = False,
    legacy_execution_enabled: bool = False,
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
            host_graph=build_host_target_agent_loop_graph_spec(),
        )
    @app.post("/agent-framework/graph:dry-run", response_model=AgentGraphRunResponse)
    def dry_run_agent_framework_graph(request: AgentGraphRunRequest) -> AgentGraphRunResponse:
        return run_netsec_v2_graph(request.model_copy(update={"dry_run": True}))
    @app.get("/agent-framework/host-target-graph", response_model=AgentGraphSpec)
    def active_host_agent_framework_graph() -> AgentGraphSpec:
        return build_host_target_agent_loop_graph_spec()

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
        if not legacy_execution_enabled:
            raise HTTPException(
                status_code=409,
                detail=(
                    "V2 graph execution is frozen; start new work through "
                    "POST /runtime-v3/runs"
                ),
            )
        return _execute_engagement_agent_graph(engagement_id, request)
