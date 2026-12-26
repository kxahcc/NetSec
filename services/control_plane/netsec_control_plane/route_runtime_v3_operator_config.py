"""Operator configuration routes for execution environments and external CLI tools."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from fastapi import Query

from .control_plane_errors import ControlPlaneContractError
from .runtime_v3_environment_profile_store import (
    EnvironmentProfileStore,
    OperatorEnvironmentProfileUpdate,
    OperatorEnvironmentProfilesResponse,
)
from .runtime_v3_environment_readiness import (
    OperatorEnvironmentReadinessResponse,
    build_environment_readiness,
    invoke_capability_preflight,
)
from .runtime_v3_external_tools import (
    ExternalCliToolStore,
    OperatorEnvironmentExecutablesResponse,
    OperatorExternalCliToolProbeRequest,
    OperatorExternalCliToolProbeResponse,
    OperatorExternalCliImportRequest,
    OperatorExternalCliToolUpdate,
    OperatorExternalCliToolsResponse,
    discover_environment_executables,
    probe_external_cli_tool,
)


def _pack_ids(catalog_provider: Callable[[], Any] | None) -> tuple[str, ...]:
    if not callable(catalog_provider):
        return ()
    catalog = catalog_provider()
    packs = getattr(catalog, "capability_packs", ()) or ()
    return tuple(
        sorted(
            {
                str(getattr(item, "pack_id", "") or "")
                for item in packs
                if str(getattr(item, "pack_id", "") or "")
            }
        )
    )


def register_runtime_v3_operator_config_routes(
    app: Any,
    *,
    environment_profile_store: EnvironmentProfileStore,
    external_tool_store: ExternalCliToolStore,
    snapshot_config_before_change: Callable[[], None],
    catalog_provider: Callable[[], Any] | None = None,
    capability_preflight_provider: Callable[..., Any] | None = None,
) -> None:
    def environment_response(store: EnvironmentProfileStore) -> OperatorEnvironmentProfilesResponse:
        return store.response(capability_pack_ids=_pack_ids(catalog_provider))

    @app.get(
        "/runtime-v3/operator/environment-profiles",
        response_model=OperatorEnvironmentProfilesResponse,
    )
    def list_operator_environment_profiles() -> OperatorEnvironmentProfilesResponse:
        try:
            return environment_response(environment_profile_store)
        except ValueError as exc:
            raise ControlPlaneContractError(str(exc)) from exc

    @app.put(
        "/runtime-v3/operator/environment-profiles/{profile_id}",
        response_model=OperatorEnvironmentProfilesResponse,
    )
    def upsert_operator_environment_profile(
        profile_id: str,
        update: OperatorEnvironmentProfileUpdate,
    ) -> OperatorEnvironmentProfilesResponse:
        snapshot_config_before_change()
        try:
            environment_profile_store.upsert(profile_id, update)
            return environment_response(environment_profile_store)
        except ValueError as exc:
            raise ControlPlaneContractError(str(exc)) from exc

    @app.delete(
        "/runtime-v3/operator/environment-profiles/{profile_id}",
        response_model=OperatorEnvironmentProfilesResponse,
    )
    def delete_operator_environment_profile(
        profile_id: str,
        actor_id: str = Query(default="operator", min_length=1, max_length=120),
        reason: str = Query(default="operator removed environment profile override", max_length=800),
    ) -> OperatorEnvironmentProfilesResponse:
        del actor_id, reason
        snapshot_config_before_change()
        try:
            environment_profile_store.delete(profile_id)
            return environment_response(environment_profile_store)
        except ValueError as exc:
            raise ControlPlaneContractError(str(exc)) from exc

    @app.get(
        "/runtime-v3/operator/environment-profiles/{profile_id}/readiness",
        response_model=OperatorEnvironmentReadinessResponse,
    )
    def get_operator_environment_readiness(
        profile_id: str,
        probe: bool = Query(default=False),
    ) -> OperatorEnvironmentReadinessResponse:
        try:
            environment = environment_profile_store.get_profile(profile_id)
        except ValueError as exc:
            raise ControlPlaneContractError(str(exc)) from exc
        preflight: tuple[Any, ...] = ()
        warning = ""
        try:
            preflight = invoke_capability_preflight(
                capability_preflight_provider,
                profile_id,
            )
        except Exception as exc:  # noqa: BLE001 - readiness must remain readable
            warning = f"capability preflight unavailable: {type(exc).__name__}"
        return build_environment_readiness(
            profile_id=profile_id,
            environment=environment,
            preflight_items=preflight,
            probe=probe,
            preflight_warning=warning,
        )

    @app.get(
        "/runtime-v3/operator/environment-profiles/{profile_id}/executables",
        response_model=OperatorEnvironmentExecutablesResponse,
    )
    def discover_operator_environment_executables(
        profile_id: str,
        query: str = Query(default="", max_length=120),
        limit: int = Query(default=200, ge=1, le=500),
    ) -> OperatorEnvironmentExecutablesResponse:
        try:
            tools = tuple(
                item.tool for item in external_tool_store.response().tools
            )
            return discover_environment_executables(
                profile_id,
                query=query,
                limit=limit,
                registered_tools=tools,
            )
        except ValueError as exc:
            raise ControlPlaneContractError(str(exc)) from exc

    @app.get(
        "/runtime-v3/operator/external-tools",
        response_model=OperatorExternalCliToolsResponse,
    )
    def list_operator_external_cli_tools() -> OperatorExternalCliToolsResponse:
        try:
            return external_tool_store.response()
        except ValueError as exc:
            raise ControlPlaneContractError(str(exc)) from exc

    @app.put(
        "/runtime-v3/operator/external-tools/{capability_id}",
        response_model=OperatorExternalCliToolsResponse,
    )
    def upsert_operator_external_cli_tool(
        capability_id: str,
        update: OperatorExternalCliToolUpdate,
    ) -> OperatorExternalCliToolsResponse:
        snapshot_config_before_change()
        try:
            return external_tool_store.upsert(capability_id, update)
        except ValueError as exc:
            raise ControlPlaneContractError(str(exc)) from exc

    @app.delete(
        "/runtime-v3/operator/external-tools/{capability_id}",
        response_model=OperatorExternalCliToolsResponse,
    )
    def delete_operator_external_cli_tool(
        capability_id: str,
        actor_id: str = Query(default="operator", min_length=1, max_length=120),
        reason: str = Query(default="operator removed external CLI tool", max_length=800),
    ) -> OperatorExternalCliToolsResponse:
        del actor_id, reason
        snapshot_config_before_change()
        try:
            return external_tool_store.delete(capability_id)
        except ValueError as exc:
            raise ControlPlaneContractError(str(exc)) from exc

    @app.post(
        "/runtime-v3/operator/external-tools:import",
        response_model=OperatorExternalCliToolsResponse,
    )
    def import_operator_external_cli_tools(
        request: OperatorExternalCliImportRequest,
    ) -> OperatorExternalCliToolsResponse:
        snapshot_config_before_change()
        try:
            return external_tool_store.import_tools(
                request.content,
                replace=request.replace,
                actor_id=request.actor_id,
            )
        except ValueError as exc:
            raise ControlPlaneContractError(str(exc)) from exc

    @app.post(
        "/runtime-v3/operator/external-tools:probe",
        response_model=OperatorExternalCliToolProbeResponse,
    )
    def probe_operator_external_cli_tool(
        request: OperatorExternalCliToolProbeRequest,
    ) -> OperatorExternalCliToolProbeResponse:
        try:
            return probe_external_cli_tool(request.tool, request.environment_profile)
        except ValueError as exc:
            raise ControlPlaneContractError(str(exc)) from exc


__all__ = ["register_runtime_v3_operator_config_routes"]
