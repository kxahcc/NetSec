from __future__ import annotations

from typing import Any

from fastapi import FastAPI
from netsec_knowledge_service import KnowledgeCatalogResponse, KnowledgeStatus

from .agent_conversations import (
    AgentConversationListResponse,
    build_agent_conversation_summaries_from_lightweight_missions,
)
from .missions import (
    LIGHTWEIGHT_MISSION_EVENT_TYPES,
    MissionListResponse,
    build_lightweight_mission_list,
)
from .tool_capabilities import build_agent_tool_catalog


def install_cold_start_warmer(
    app: FastAPI,
    *,
    active_store: Any,
    active_settings: Any,
    active_mcp_connector_store: Any,
    active_knowledge_catalog_store: Any,
    missions_view_cache: Any,
    conversations_view_cache: Any,
    knowledge_catalog_view_cache: Any,
) -> None:
    """Install the best-effort, post-listen projection warmer.

    Startup warming is a latency optimization, never a readiness condition. A
    warmer failure must therefore leave the application usable and must not
    leak into an accepted product state.
    """

    def warm_expensive_projections() -> None:
        try:
            records = active_store.list_engagements()
            report_warmer = getattr(app.state, "warm_report_views", None)
            if callable(report_warmer):
                try:
                    report_warmer(records)
                except Exception:  # noqa: BLE001 - warm-up must never be fatal
                    pass

            mission_view = _build_lightweight_mission_view(active_store, records)
            missions_view_cache.set("missions:system:lightweight", mission_view)
            conversations_view_cache.set(
                "conversations:system:lightweight",
                AgentConversationListResponse(
                    conversations=(
                        build_agent_conversation_summaries_from_lightweight_missions(
                            mission_view.missions
                        )
                    )
                ),
            )
        except Exception:  # noqa: BLE001 - warm-up must never be fatal
            pass

        try:
            knowledge_entries = active_knowledge_catalog_store.list_catalog(
                statuses=tuple(KnowledgeStatus),
                include_expired=True,
            )
            knowledge_catalog_view_cache.set(
                "knowledge:system:1:1",
                KnowledgeCatalogResponse(entries=knowledge_entries),
            )
        except Exception:  # noqa: BLE001 - warm-up must never be fatal
            pass

        status_warmer = getattr(app.state, "system_status_warm", None)
        if callable(status_warmer):
            try:
                status_warmer()
            except Exception:  # noqa: BLE001 - warm-up must never be fatal
                pass

        try:
            build_agent_tool_catalog(
                agent_role="host_pentest",
                current_phase="host_validation",
                tools_path=active_settings.tools_path,
                mcp_servers_path=active_mcp_connector_store.catalog_path(),
                max_tools=64,
            )
        except Exception:  # noqa: BLE001 - never fatal
            pass

    app.state.warm_cold_start = warm_expensive_projections


def _build_lightweight_mission_view(
    active_store: Any,
    records: tuple[Any, ...] | list[Any],
) -> MissionListResponse:
    events_by_engagement: dict[str, tuple[Any, ...]] = {}
    lightweight_events = (
        *active_store.list_events_by_types_globally(LIGHTWEIGHT_MISSION_EVENT_TYPES),
        *active_store.list_latest_events_by_type_globally(
            "agent_framework.graph_run"
        ),
    )
    for event in lightweight_events:
        events_by_engagement[event.engagement_id] = (
            *events_by_engagement.get(event.engagement_id, ()),
            event,
        )

    host_runs_by_engagement: dict[str, tuple[Any, ...]] = {}
    for host_run in active_store.list_host_runs_globally():
        host_runs_by_engagement[host_run.engagement_id] = (
            *host_runs_by_engagement.get(host_run.engagement_id, ()),
            host_run,
        )

    missions = tuple(
        mission
        for record in records
        for mission in build_lightweight_mission_list(
            engagement=record,
            host_runs=host_runs_by_engagement.get(record.engagement_id, ()),
            events=events_by_engagement.get(record.engagement_id, ()),
        )
    )
    return MissionListResponse(
        missions=tuple(
            sorted(
                missions,
                key=lambda item: (item.updated_at, item.created_at),
                reverse=True,
            )
        )
    )
