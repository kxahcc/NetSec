from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Callable

from fastapi import FastAPI

from .auth_backend import AuthBackend, auth_exempt_path
from .auth_router import create_auth_router
from .auth_store import InMemoryUserStore, SqlUserStore, generate_auth_secret
from .auth_users import AuthConfig
from .multitenant_auth_guard import install_multitenant_auth_guard
from .sql_store import SqlControlPlaneStore


def install_authentication(
    app: FastAPI,
    *,
    active_settings: Any,
    active_store: Any,
    runtime_getter: Callable[[], Any],
    locate_mission: Callable[..., Any],
    locate_conversation: Callable[..., Any],
    report_snapshot_by_id: Callable[..., Any],
    knowledge_document_service: Any,
    knowledge_catalog_store: Any,
) -> AuthBackend:
    """Install the auth backend, router and the multi-tenant request guard."""

    auth_secret_path = Path(active_settings.auth_secret_path)
    if active_settings.auth_enabled and not auth_secret_path.exists():
        auth_secret_path.parent.mkdir(parents=True, exist_ok=True)
        auth_secret_path.write_text(generate_auth_secret(), encoding="utf-8")
        try:
            auth_secret_path.chmod(0o600)
        except OSError:
            pass

    auth_secret = (
        auth_secret_path.read_text(encoding="utf-8").strip()
        if auth_secret_path.exists()
        and auth_secret_path.read_text(encoding="utf-8").strip()
        else generate_auth_secret()
    )
    user_store = (
        SqlUserStore(active_store.engine)
        if isinstance(active_store, SqlControlPlaneStore)
        else InMemoryUserStore()
    )
    auth_backend = AuthBackend(
        user_store,
        AuthConfig(
            secret=auth_secret,
            allow_self_registration=active_settings.allow_self_registration,
            access_ttl_seconds=active_settings.auth_access_ttl_seconds,
            refresh_ttl_days=active_settings.auth_refresh_ttl_days,
        ),
    )

    if active_settings.auth_enabled and user_store.count_users() == 0:
        admin_password = os.environ.get(active_settings.admin_password_env) or None
        dev_default_allowed = (
            active_settings.dev_default_admin_password
            and active_settings.host in {"127.0.0.1", "localhost", "::1"}
        )
        auth_backend.ensure_admin(
            username=active_settings.admin_username,
            password=admin_password,
            dev_default_allowed=dev_default_allowed,
            admin_password_env=active_settings.admin_password_env,
        )

    app.include_router(
        create_auth_router(
            auth_backend,
            auth_enabled=active_settings.auth_enabled,
            allow_self_registration=active_settings.allow_self_registration,
            login_rate_limit=active_settings.auth_login_rate_limit,
            login_rate_window_seconds=active_settings.auth_login_rate_window_seconds,
            audit_path=active_settings.auth_audit_path,
        )
    )

    if active_settings.auth_enabled:
        install_multitenant_auth_guard(
            app,
            auth_backend=auth_backend,
            active_store=active_store,
            auth_exempt_path=auth_exempt_path,
            runtime_getter=runtime_getter,
            locate_mission=locate_mission,
            locate_conversation=locate_conversation,
            report_snapshot_by_id=report_snapshot_by_id,
            knowledge_document_service=knowledge_document_service,
            knowledge_catalog_store=knowledge_catalog_store,
        )
    return auth_backend
