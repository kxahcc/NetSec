"""Install single-admin authentication routes and request middleware."""

from __future__ import annotations

from typing import Any

from fastapi import FastAPI

from .auth_router import create_auth_router
from .server import LOOPBACK_HOSTS
from .single_admin_auth import SingleAdminAuth
from .single_admin_auth_guard import (
    auth_exempt_path,
    install_single_admin_auth_guard,
)


def install_authentication(
    app: FastAPI,
    *,
    active_settings: Any,
) -> SingleAdminAuth:
    auth_service = SingleAdminAuth(
        active_settings.runtime_v3_database_path,
        username=active_settings.admin_username,
        session_ttl_seconds=active_settings.auth_session_ttl_seconds,
        setup_allowed=active_settings.host in LOOPBACK_HOSTS,
        audit_path=active_settings.auth_audit_path,
    )
    if active_settings.auth_enabled:
        auth_service.bootstrap_from_environment(
            password_env=active_settings.admin_password_env
        )
    app.include_router(
        create_auth_router(
            auth_service,
            auth_enabled=active_settings.auth_enabled,
            login_rate_limit=active_settings.auth_login_rate_limit,
            login_rate_window_seconds=active_settings.auth_login_rate_window_seconds,
            audit_path=active_settings.auth_audit_path,
        )
    )
    if active_settings.auth_enabled:
        install_single_admin_auth_guard(
            app,
            auth_service=auth_service,
            exempt_path=auth_exempt_path,
        )
    return auth_service


__all__ = ["install_authentication"]
