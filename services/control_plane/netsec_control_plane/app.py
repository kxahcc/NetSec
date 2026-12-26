"""NetSec Runtime V3 control-plane application composition."""

from __future__ import annotations

import json
import logging
import threading
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from starlette.middleware.gzip import GZipMiddleware

if TYPE_CHECKING:
    from netsec_knowledge_service import (
        KnowledgeCatalogStore,
        KnowledgeOnlineSearchGateway,
        KnowledgeRegistry,
    )
    from netsec_skill_service import SkillRegistry

from .app_cache import AppScopedViewCache
from .app_auth_composition import install_authentication
from .config_audit import ConfigSnapshotStore
from .console_static import (
    _mount_console_entry_redirects,
    _mount_operator_console,
)
from .exception_handlers import install_exception_handlers
from .knowledge_bootstrap import build_knowledge_services
from .mcp_config import LocalMCPConnectorConfigStore
from .mcp_probe import DefaultMCPConnectorProber, MCPConnectorProber
from .model_config import LocalModelConfigStore
from .runtime_config_view import runtime_config_snapshot as _runtime_config_snapshot
from netsec_execution_service import EnvironmentProfileStore
from .runtime_v3_external_tools import ExternalCliToolStore, attach_external_tool_provider
from .runtime_v3_app_integration import install_runtime_v3_product_surface
from .runtime_v3_product_store import RuntimeV3ProductStore
from .route_health import register_health_routes
from .route_knowledge import register_knowledge_routes
from .route_mcp_connectors import register_mcp_connectors_routes
from .route_model_provider import register_model_provider_routes
from .route_platform_status import register_platform_status_routes
from .route_runtime_config import register_runtime_config_routes
from .route_runtime_v3_operator_config import register_runtime_v3_operator_config_routes
from .route_secrets import register_secrets_routes
from .route_skills import register_skills_routes
from .secret_store import SecretStore
from .server import ServerSettings, require_safe_bind, resolve_server_settings_paths
from .system_config import LocalSystemConfigStore


_REPO_ROOT = Path(__file__).resolve().parents[3]


def _bearer_token(request: Request) -> str:
    authorization = request.headers.get("authorization") or ""
    if authorization.lower().startswith("bearer "):
        return authorization
    token = request.query_params.get("access_token") or ""
    return f"Bearer {token}" if token else ""


def _tenant_owner(
    request: Request,
    *,
    active_settings: Any,
    active_auth_backend: Any,
) -> tuple[str | None, bool]:
    if not active_settings.auth_enabled:
        return None, True
    try:
        current = active_auth_backend.resolve_bearer(_bearer_token(request))
    except Exception:
        current = None
    if current is None:
        return None, False
    is_admin = str(getattr(current, "role", "") or "") == "admin"
    if is_admin:
        return None, True
    return str(getattr(current, "user_id", "") or ""), False


def _require_admin(
    request: Request,
    *,
    active_settings: Any,
) -> None:
    if not active_settings.auth_enabled:
        return
    current = getattr(request.state, "current_user", None)
    if current is None or str(getattr(current, "role", "") or "") != "admin":
        raise HTTPException(status_code=403, detail="admin role required")


logger = logging.getLogger(__name__)


def create_app(
    *,
    settings: ServerSettings | None = None,
    system_config_store: LocalSystemConfigStore | None = None,
    model_config_store: LocalModelConfigStore | None = None,
    mcp_connector_store: LocalMCPConnectorConfigStore | None = None,
    mcp_connector_prober: MCPConnectorProber | None = None,
    environment_profile_store: EnvironmentProfileStore | None = None,
    external_tool_store: ExternalCliToolStore | None = None,
    secret_store: SecretStore | None = None,
    skill_registry: SkillRegistry | None = None,
    knowledge_registry: KnowledgeRegistry | None = None,
    knowledge_catalog_store: KnowledgeCatalogStore | None = None,
    knowledge_embedding_provider: Any | None = None,
    knowledge_online_search_gateway: KnowledgeOnlineSearchGateway | None = None,
    user_store: Any | None = None,
    enable_background_services: bool = False,
    ephemeral_target_manager: Any | None = None,
) -> FastAPI:
    requested_settings = resolve_server_settings_paths(settings or ServerSettings())
    require_safe_bind(requested_settings)

    active_system_config_store = system_config_store or LocalSystemConfigStore(
        config_path=Path(requested_settings.system_config_path),
        secret_path=Path(requested_settings.system_secret_path),
        defaults_path=Path(requested_settings.control_plane_defaults_path),
    )
    saved_system_config = active_system_config_store.get_document()
    explicit_fields = set(getattr(settings, "model_fields_set", ())) if settings else set()
    runtime_updates: dict[str, Any] = {
        "system_config_path": str(active_system_config_store.config_path),
        "system_secret_path": str(active_system_config_store.secret_path),
    }
    if "database_url" not in explicit_fields or requested_settings.database_url is None:
        if (
            active_system_config_store.source() != "runtime_config"
            and saved_system_config.database.backend == "sqlite"
        ):
            # A fresh V3 deployment uses the same SQLite file for product
            # state and Knowledge until an operator persists a separate
            # database document under runtime/config.
            runtime_updates["database_url"] = (
                "sqlite:///"
                + Path(requested_settings.runtime_v3_database_path).as_posix()
            )
        else:
            runtime_updates["database_url"] = (
                active_system_config_store.effective_database_url(
                    saved_system_config
                )
            )
    if "knowledge_embedding" not in explicit_fields:
        runtime_updates["knowledge_embedding"] = (
            active_system_config_store.effective_embedding_config(saved_system_config)
        )
    if "knowledge_vector_index" not in explicit_fields:
        runtime_updates["knowledge_vector_index"] = saved_system_config.vector_index
    if "knowledge_reranker" not in explicit_fields:
        runtime_updates["knowledge_reranker"] = saved_system_config.reranker
    if "knowledge_search_index" not in explicit_fields:
        runtime_updates["knowledge_search_index"] = saved_system_config.search_index
    if "knowledge_retrieval" not in explicit_fields:
        runtime_updates["knowledge_retrieval"] = saved_system_config.retrieval
    if "knowledge_graph" not in explicit_fields:
        runtime_updates["knowledge_graph"] = saved_system_config.knowledge_graph
    if "knowledge_object_storage" not in explicit_fields:
        runtime_updates["knowledge_object_storage"] = saved_system_config.object_storage
    active_settings = requested_settings.model_copy(update=runtime_updates)

    active_secret_store = secret_store or SecretStore(
        Path(active_settings.system_secret_path).parent
    )
    active_model_config_store = model_config_store or LocalModelConfigStore(
        active_settings.model_defaults,
        config_path=Path(active_settings.model_config_path),
        secret_path=Path(active_settings.model_secret_path),
        secret_store=active_secret_store,
    )
    active_mcp_connector_store = (
        mcp_connector_store
        or LocalMCPConnectorConfigStore(
            defaults_path=Path(active_settings.control_plane_defaults_path)
        )
    )
    active_mcp_connector_prober = mcp_connector_prober or DefaultMCPConnectorProber()
    active_environment_profile_store = (
        environment_profile_store or EnvironmentProfileStore()
    )
    active_external_tool_store = external_tool_store or ExternalCliToolStore()
    if skill_registry is None:
        from netsec_skill_service import SkillRegistry

        skill_registry = SkillRegistry()
    active_skill_registry = skill_registry
    knowledge = build_knowledge_services(
        active_settings=active_settings,
        active_system_config_store=active_system_config_store,
        active_model_config_store=active_model_config_store,
        knowledge_registry=knowledge_registry,
        knowledge_embedding_provider=knowledge_embedding_provider,
        knowledge_online_search_gateway=knowledge_online_search_gateway,
        knowledge_catalog_store=knowledge_catalog_store,
        enable_background_services=enable_background_services,
    )
    product_store = RuntimeV3ProductStore(active_settings.runtime_v3_database_path)

    knowledge_reindex_pending = threading.Event()
    knowledge_reindex_lock = threading.Lock()
    knowledge_catalog_view_cache = AppScopedViewCache(max_age_seconds=30.0)
    knowledge_daemon = knowledge.maintenance_daemon
    reindex_stop = threading.Event()

    def _reindex_loop() -> None:
        while not reindex_stop.is_set():
            if not knowledge_reindex_pending.wait(timeout=1.0):
                continue
            knowledge_reindex_pending.clear()
            with knowledge_reindex_lock:
                try:
                    knowledge.catalog_store.reindex()
                except Exception:  # noqa: BLE001 - background maintenance must not die
                    continue

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        if knowledge_daemon is not None:
            knowledge_daemon.start()
        reindex_thread = threading.Thread(
            target=_reindex_loop,
            name="knowledge-deferred-reindex",
            daemon=True,
        )
        reindex_thread.start()
        trigger_stop = threading.Event()
        trigger_thread: threading.Thread | None = None
        if enable_background_services and getattr(runtime_surface, "trigger_service", None) is not None:
            def _trigger_loop() -> None:
                while not trigger_stop.is_set():
                    try:
                        runtime_surface.trigger_service.dispatch_batch(max_batch=4)
                    except Exception:  # noqa: BLE001 - scheduler must not die silently
                        logger.exception("runtime v3 trigger scheduler tick failed")
                    trigger_stop.wait(15.0)

            trigger_thread = threading.Thread(
                target=_trigger_loop,
                name="runtime-v3-trigger-scheduler",
                daemon=True,
            )
            trigger_thread.start()
        try:
            yield
        finally:
            trigger_stop.set()
            if trigger_thread is not None:
                trigger_thread.join(timeout=2.0)
            reindex_stop.set()
            knowledge_reindex_pending.set()
            reindex_thread.join(timeout=2.0)
            if knowledge_daemon is not None:
                knowledge_daemon.stop()
            runtime_surface.manager.stop_supervisor()

    app = FastAPI(
        title="NetSec Runtime V3 Control Plane",
        version="3.0.0",
        lifespan=lifespan,
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=(
            "http://127.0.0.1:4173",
            "http://localhost:4173",
            "http://127.0.0.1:5173",
            "http://localhost:5173",
        ),
        allow_origin_regex=r"^http://(?:127\.0\.0\.1|localhost)(?::\d+)?$",
        allow_credentials=True,
        allow_methods=("GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"),
        allow_headers=("*",),
    )
    app.add_middleware(GZipMiddleware, minimum_size=1024)
    install_exception_handlers(app)

    auth_backend = install_authentication(
        app,
        active_settings=active_settings,
        product_store=product_store,
        user_store=user_store,
        knowledge_document_service=knowledge.document_service,
        knowledge_catalog_store=knowledge.catalog_store,
    )

    def tenant_owner(request: Request) -> tuple[str | None, bool]:
        return _tenant_owner(
            request,
            active_settings=active_settings,
            active_auth_backend=auth_backend,
        )

    def resolve_model_owner(
        request: Request,
        explicit_owner: str | None = None,
    ) -> str | None:
        owner, is_admin = tenant_owner(request)
        if explicit_owner and is_admin:
            return str(explicit_owner).strip() or None
        return None if is_admin else owner

    def require_admin_for_route(request: Request) -> None:
        _require_admin(request, active_settings=active_settings)

    governance_lock = threading.Lock()
    governance_audit_path = (
        Path(active_settings.system_config_path).resolve().parent.parent
        / "state"
        / "governance-audit.jsonl"
    )

    def audit_governance(
        event_type: str,
        payload: dict[str, Any],
        *,
        actor: str = "operator",
    ) -> None:
        record = {
            "event_type": event_type,
            "actor": actor,
            "payload": payload,
            "at": datetime.now(timezone.utc).isoformat(),
        }
        try:
            with governance_lock:
                governance_audit_path.parent.mkdir(parents=True, exist_ok=True)
                with governance_audit_path.open("a", encoding="utf-8") as handle:
                    handle.write(json.dumps(record, ensure_ascii=False) + "\n")
        except OSError:
            return

    config_snapshot_store = ConfigSnapshotStore(
        Path(active_settings.system_config_path).resolve().parent.parent
        / "state"
        / "config-snapshots"
    )

    def snapshot_config_before_change() -> None:
        for candidate in (
            active_system_config_store.config_path,
            active_model_config_store.config_path,
            active_mcp_connector_store.config_path,
            active_environment_profile_store.path,
            active_external_tool_store.path,
        ):
            path = Path(candidate)
            if path.is_file():
                config_snapshot_store.snapshot(path)

    runtime_surface = install_runtime_v3_product_surface(
        app,
        active_settings=active_settings,
        model_config_store=active_model_config_store,
        mcp_config_store=active_mcp_connector_store,
        skill_registry=active_skill_registry,
        knowledge_catalog_store=knowledge.catalog_store,
        owner_resolver=tenant_owner,
        product_store=product_store,
        ephemeral_target_manager=ephemeral_target_manager,
        secret_store=active_secret_store,
    )
    attach_external_tool_provider(
        runtime_surface.manager,
        lambda _task=None: active_external_tool_store.enabled_tools(),
    )

    register_health_routes(app, active_settings=active_settings)
    register_platform_status_routes(
        app,
        active_settings=active_settings,
        active_model_config_store=active_model_config_store,
        active_knowledge_catalog_store=knowledge.catalog_store,
        active_mcp_connector_store=active_mcp_connector_store,
        active_skill_registry=active_skill_registry,
        product_store=product_store,
        catalog_provider=runtime_surface.manager.catalog,
        capability_preflight_provider=runtime_surface.manager.capability_preflight,
        database_engine=getattr(knowledge.sql_store, "engine", None),
    )
    register_runtime_v3_operator_config_routes(
        app,
        environment_profile_store=active_environment_profile_store,
        external_tool_store=active_external_tool_store,
        snapshot_config_before_change=snapshot_config_before_change,
        catalog_provider=lambda: runtime_surface.manager.catalog(),
        capability_preflight_provider=runtime_surface.manager.capability_preflight,
    )
    register_runtime_config_routes(
        app,
        _snapshot_config_before_change=snapshot_config_before_change,
        active_knowledge_sql_store=knowledge.sql_store,
        active_settings=active_settings,
        active_system_config_store=active_system_config_store,
        runtime_config_snapshot=lambda: _runtime_config_snapshot(
            active_settings=active_settings,
            active_system_config_store=active_system_config_store,
            knowledge=knowledge,
            runtime_policy_provider=(
                runtime_surface.runtime_policy_service.admission_policy
                if getattr(runtime_surface, "runtime_policy_service", None)
                is not None
                else None
            ),
        ),
    )
    register_model_provider_routes(
        app,
        _resolve_model_owner=resolve_model_owner,
        _snapshot_config_before_change=snapshot_config_before_change,
        active_model_config_store=active_model_config_store,
    )
    register_mcp_connectors_routes(
        app,
        _snapshot_config_before_change=snapshot_config_before_change,
        active_mcp_connector_prober=active_mcp_connector_prober,
        active_mcp_connector_store=active_mcp_connector_store,
    )
    register_knowledge_routes(
        app,
        _tenant_owner_from_request=tenant_owner,
        active_knowledge_catalog_store=knowledge.catalog_store,
        active_knowledge_document_service=knowledge.document_service,
        active_knowledge_refresh_service=knowledge.refresh_service,
        active_knowledge_registry=knowledge.registry,
        active_knowledge_sql_store=knowledge.sql_store,
        knowledge_maintenance_daemon=knowledge.maintenance_daemon,
        knowledge_reindex_pending=knowledge_reindex_pending,
        knowledge_catalog_view_cache=knowledge_catalog_view_cache,
    )
    register_skills_routes(
        app,
        active_skill_registry=active_skill_registry,
    )
    register_secrets_routes(
        app,
        active_secret_store=active_secret_store,
        active_settings=active_settings,
        _require_admin=require_admin_for_route,
        _audit_governance=audit_governance,
        active_mcp_connector_store=active_mcp_connector_store,
    )

    app.state.settings = active_settings
    app.state.system_config_store = active_system_config_store
    app.state.model_config_store = active_model_config_store
    app.state.mcp_connector_store = active_mcp_connector_store
    app.state.environment_profile_store = active_environment_profile_store
    app.state.external_tool_store = active_external_tool_store
    app.state.skill_registry = active_skill_registry
    app.state.knowledge_registry = knowledge.registry
    app.state.knowledge_catalog_store = knowledge.catalog_store
    app.state.product_store = product_store
    app.state.runtime_v3_manager = runtime_surface.manager
    app.state.runtime_v3_product_service = runtime_surface.product_service

    _mount_operator_console(app)
    _mount_console_entry_redirects(app)
    return app
