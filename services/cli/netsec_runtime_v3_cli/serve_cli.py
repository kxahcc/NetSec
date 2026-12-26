"""Cross-platform control-plane and background-worker launchers."""

from __future__ import annotations

import asyncio
import signal
import sys
from typing import Any

from .runtime_home import RuntimeHome


def _control_plane_modules() -> tuple[Any, ...]:
    try:
        from netsec_control_plane.app import create_app
        from netsec_control_plane.mcp_config import LocalMCPConnectorConfigStore
        from netsec_control_plane.runtime_v3_external_tools import ExternalCliToolStore
        from netsec_control_plane.server import ServerSettings, require_safe_bind
    except ModuleNotFoundError as exc:
        raise RuntimeError(
            "Control-plane commands require the control-plane package. "
            "Install it with: python -m pip install -e '.[control-plane]'"
        ) from exc
    from netsec_execution_service import EnvironmentProfileStore

    return (
        create_app,
        LocalMCPConnectorConfigStore,
        ExternalCliToolStore,
        ServerSettings,
        require_safe_bind,
        EnvironmentProfileStore,
    )


def build_server_settings(
    home: RuntimeHome,
    *,
    host: str = "127.0.0.1",
    port: int = 8000,
    auth_enabled: bool = False,
    database_url: str | None = None,
    auto_recover: bool = True,
) -> Any:
    (
        _create_app,
        _mcp_store,
        _external_tool_store,
        server_settings_type,
        _require_safe_bind,
        _environment_store,
    ) = _control_plane_modules()
    return server_settings_type(
        host=host,
        port=port,
        auth_enabled=auth_enabled,
        database_url=database_url,
        control_plane_defaults_path=str(home.control_plane_defaults_path),
        auth_secret_path=str(home.auth_secret_path),
        auth_audit_path=str(home.auth_audit_path),
        system_config_path=str(home.system_config_path),
        system_secret_path=str(home.system_secret_path),
        model_config_path=str(home.model_config_path),
        model_secret_path=str(home.model_secret_path),
        runtime_v3_database_path=str(home.runtime_database_path),
        runtime_v3_memory_path=str(home.memory_database_path),
        runtime_v3_artifact_directory=str(home.artifacts_dir),
        runtime_v3_workspace_directory=str(home.workspaces_dir),
        runtime_v3_package_directory=str(home.packages_dir),
        runtime_v3_project_materials_directory=str(home.materials_dir),
        runtime_v3_auto_recover=auto_recover,
        knowledge_inbox_path=str(home.knowledge_inbox_dir),
        knowledge_inbox_manifest_path=str(home.knowledge_manifest_path),
    )


def build_control_plane_app(
    home: RuntimeHome,
    settings: Any,
    *,
    enable_background_services: bool,
) -> Any:
    (
        create_app,
        mcp_store_type,
        external_tool_store_type,
        _server_settings_type,
        _require_safe_bind,
        environment_store_type,
    ) = _control_plane_modules()
    home.apply_environment()
    return create_app(
        settings=settings,
        environment_profile_store=environment_store_type(
            home.environment_profiles_path,
            base_profiles_path=(
                home.project_root
                / "configs"
                / "runtime-v3"
                / "environment-profiles.yaml"
            ),
        ),
        external_tool_store=external_tool_store_type(home.external_tools_path),
        mcp_connector_store=mcp_store_type(
            config_path=home.mcp_connectors_path,
            defaults_path=home.control_plane_defaults_path,
        ),
        enable_background_services=enable_background_services,
    )


def _require_initialized(home: RuntimeHome) -> dict[str, Any]:
    manifest = home.load_manifest()
    if manifest is None:
        raise RuntimeError(
            f"Runtime home is not initialized: {home.root}. Run: netsec init --home {home.root}"
        )
    return manifest


def serve_control_plane(home: RuntimeHome, args: Any) -> dict[str, Any]:
    _require_initialized(home)
    settings = build_server_settings(
        home,
        host=str(args.host),
        port=int(args.port),
        auth_enabled=bool(args.auth_enabled),
        database_url=args.database_url,
        auto_recover=not bool(args.no_auto_recover),
    )
    _require_safe_bind = _control_plane_modules()[4]
    _require_safe_bind(settings)
    if args.check:
        checked = settings.model_copy(
            update={"runtime_v3_auto_recover": False}
        )
        app = build_control_plane_app(
            home,
            checked,
            enable_background_services=False,
        )
        return {
            "schema_version": "netsec.runtime_v3_serve_check/1",
            "status": "ok",
            "home": str(home.root),
            "host": settings.host,
            "port": settings.port,
            "auth_enabled": settings.auth_enabled,
            "runtime_database_path": settings.runtime_v3_database_path,
            "app_title": str(app.title),
        }
    try:
        import uvicorn
    except ModuleNotFoundError as exc:
        raise RuntimeError(
            "Serving the control plane requires uvicorn. "
            "Install it with: python -m pip install -e '.[control-plane]'"
        ) from exc
    app = build_control_plane_app(
        home,
        settings,
        enable_background_services=not bool(args.no_background_services),
    )
    print(
        f"NetSec Runtime V3 Web: http://{settings.host}:{settings.port}/app/",
        file=sys.stderr,
        flush=True,
    )
    uvicorn.run(
        app,
        host=settings.host,
        port=settings.port,
        timeout_graceful_shutdown=15,
    )
    return {
        "schema_version": "netsec.runtime_v3_serve_result/1",
        "status": "stopped",
    }


def _json_value(value: Any) -> Any:
    if hasattr(value, "model_dump"):
        return value.model_dump(mode="json")
    if isinstance(value, (list, tuple, set, frozenset)):
        return [_json_value(item) for item in value]
    if isinstance(value, dict):
        return {str(key): _json_value(item) for key, item in value.items()}
    return value


def _worker_once(home: RuntimeHome, settings: Any) -> dict[str, Any]:
    checked = settings.model_copy(update={"runtime_v3_auto_recover": False})
    app = build_control_plane_app(
        home,
        checked,
        enable_background_services=False,
    )
    surface = app.state.runtime_v3_product_surface
    recovered = surface.manager.recover_running()
    operations = surface.manager.tick_sustained_operations()
    dispatched = surface.trigger_service.dispatch_batch(max_batch=4)
    return {
        "schema_version": "netsec.runtime_v3_worker_once/1",
        "status": "ok",
        "home": str(home.root),
        "recovered_runs": _json_value(recovered),
        "operation_ticks": _json_value(operations),
        "trigger_dispatches": _json_value(dispatched),
    }


async def _run_worker_until_signal(app: Any) -> None:
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()

    def request_stop(*_args: Any) -> None:
        loop.call_soon_threadsafe(stop.set)

    for name in ("SIGINT", "SIGTERM", "SIGBREAK"):
        signal_value = getattr(signal, name, None)
        if signal_value is not None:
            signal.signal(signal_value, request_stop)
    async with app.router.lifespan_context(app):
        await stop.wait()


def serve_worker(home: RuntimeHome, args: Any) -> dict[str, Any]:
    _require_initialized(home)
    settings = build_server_settings(
        home,
        auto_recover=not bool(args.no_auto_recover),
    )
    if args.once:
        return _worker_once(home, settings)
    app = build_control_plane_app(
        home,
        settings,
        enable_background_services=True,
    )
    print(
        f"NetSec Runtime V3 worker started for {home.root}",
        file=sys.stderr,
        flush=True,
    )
    asyncio.run(_run_worker_until_signal(app))
    return {
        "schema_version": "netsec.runtime_v3_worker_result/1",
        "status": "stopped",
        "home": str(home.root),
    }


__all__ = [
    "build_control_plane_app",
    "build_server_settings",
    "serve_control_plane",
    "serve_worker",
]
