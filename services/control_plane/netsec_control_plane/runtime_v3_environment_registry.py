"""Build the environment-aware capability registry for a Runtime V3 Run."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path
from typing import Any

from agent.runtime import build_domain_pack_registry
from netsec_execution_service import (
    process_provider_kind,
    remote_python_runtime_binary,
    workspace_runtime_is_local,
)
from netsec_runtime_v3_contracts import ExecutionEnvironmentSpec


def build_runtime_v3_environment_registry(
    *,
    workspace: Path,
    process_runner: Any,
    environment: ExecutionEnvironmentSpec,
    browser_driver: Any,
    mcp_tools: Sequence[Any] = (),
    allowed_pack_ids: tuple[str, ...] | None = None,
    extra_packs: tuple[Any, ...] = (),
    external_tools: Sequence[Any] = (),
    skill_search_handler: Any = None,
) -> Any:
    """Keep provider/environment selection out of the Run manager aggregate."""

    return build_domain_pack_registry(
        workspace=workspace,
        mcp_tools=mcp_tools,
        process_runner=process_runner,
        process_provider=process_provider_kind(environment),
        browser_driver=browser_driver,
        allowed_pack_ids=allowed_pack_ids,
        extra_packs=extra_packs,
        external_tools=external_tools,
        skill_search_handler=skill_search_handler,
        workspace_runtime_local=workspace_runtime_is_local(environment),
        remote_python_binary=remote_python_runtime_binary(environment),
    )


__all__ = ["build_runtime_v3_environment_registry"]
