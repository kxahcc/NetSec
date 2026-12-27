"""Authentication middleware for the single-admin control plane."""

from __future__ import annotations

from typing import Any, Callable

from fastapi.responses import JSONResponse

from .single_admin_auth import SESSION_COOKIE_NAME, SingleAdminAuth


AUTH_EXEMPT_PREFIXES = (
    "/auth/",
    "/health",
    "/app",
    "/assets/",
    "/favicon",
)


def auth_exempt_path(path: str) -> bool:
    return any(path.startswith(prefix) for prefix in AUTH_EXEMPT_PREFIXES)


def bearer_token(header_value: str | None) -> str:
    value = str(header_value or "").strip()
    if value.lower().startswith("bearer "):
        return value.split(" ", 1)[1].strip()
    return ""


def request_session_token(request: Any) -> str:
    cookie = request.cookies.get(SESSION_COOKIE_NAME)
    if cookie:
        return str(cookie)
    return bearer_token(request.headers.get("authorization"))


def install_single_admin_auth_guard(
    app: Any,
    *,
    auth_service: SingleAdminAuth,
    exempt_path: Callable[[str], bool] = auth_exempt_path,
) -> None:
    @app.middleware("http")
    async def auth_guard(request: Any, call_next: Any) -> Any:
        path = request.url.path
        if request.method == "OPTIONS" or exempt_path(path):
            return await call_next(request)
        token = request_session_token(request)
        current = auth_service.resolve_session(token)
        if current is None:
            return JSONResponse(
                status_code=401,
                content={"detail": "authentication required"},
            )
        request.state.current_user = current
        return await call_next(request)


__all__ = [
    "AUTH_EXEMPT_PREFIXES",
    "auth_exempt_path",
    "bearer_token",
    "install_single_admin_auth_guard",
    "request_session_token",
]
