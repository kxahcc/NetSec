from __future__ import annotations

from typing import Any, Literal
from fastapi import Query
from .app_helpers import (
    _build_agent_context_response,
)
from .app_models import (
    AgentContextRequest,
    AgentContextResponse,
)




def register_engagement_agent_context_routes(
    app: Any,
    *,
    active_knowledge_catalog_store: Any,
    active_knowledge_embedding_provider: Any,
    active_knowledge_registry: Any,
    active_knowledge_sql_store: Any,
    active_mcp_connector_store: Any,
    active_model_config_store: Any,
    active_settings: Any,
    active_skill_registry: Any,
    active_store: Any,
) -> None:
    @app.post("/engagements/{engagement_id}/agent-context", response_model=AgentContextResponse)
    def build_agent_context(engagement_id: str, request: AgentContextRequest) -> AgentContextResponse:
        return _build_agent_context_response(
            engagement_id,
            request,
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
    @app.get("/engagements/{engagement_id}/agent-context/preflight", response_model=AgentContextResponse)
    def build_agent_context_preflight(
        engagement_id: str,
        agent_role: Literal["auto", "supervisor", "web_asset_intelligence", "host_pentest"] = "auto",
        asset_ids: tuple[str, ...] = Query(default=()),
        host_run_id: str | None = None,
    ) -> AgentContextResponse:
        return _build_agent_context_response(
            engagement_id,
            AgentContextRequest(
                agent_role=agent_role,
                asset_ids=asset_ids,
                host_run_id=host_run_id,
                explicit_goal="Read-only Agent Context preflight for Worker Pool or Host runtime startup.",
                max_knowledge_hits=1,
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
