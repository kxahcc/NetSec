from __future__ import annotations

from .agent_runtime_config import (
    AgentRuntimeConfigResponse,
    AgentRuntimeConfigMutationResponse,
    AgentRuntimeConfigUpdate,
)

from typing import Any

from .app_helpers import *  # noqa: F403,F405
from .app_models import *  # noqa: F403,F405


def register_agent_runtime_config_routes(
    app: Any,
    *,
    _snapshot_config_before_change: Any,
    active_agent_runtime_config_store: Any,
) -> None:
    @app.get("/agent-runtime-config", response_model=AgentRuntimeConfigResponse)
    def get_agent_runtime_config() -> AgentRuntimeConfigResponse:
        document = active_agent_runtime_config_store.get_document()
        return AgentRuntimeConfigResponse(
            config=document,
            config_path=str(active_agent_runtime_config_store.config_path),
            source=(
                "persisted"
                if active_agent_runtime_config_store.config_path.is_file()
                else "defaults"
            ),
        )
    @app.put("/agent-runtime-config", response_model=AgentRuntimeConfigMutationResponse)
    def update_agent_runtime_config(
        request: AgentRuntimeConfigUpdate,
    ) -> AgentRuntimeConfigMutationResponse:
        _snapshot_config_before_change()
        return active_agent_runtime_config_store.update(request)
