from __future__ import annotations

from typing import Any

from fastapi.responses import JSONResponse

from .auth import (
    auth_required,
    auth_role,
    auth_token,
    authenticate,
    is_loopback_host,
    origin_allowed,
)


def install_governance_auth_middleware(app: Any, *, active_settings: Any) -> None:
    """Install the legacy deployment-token and viewer-role boundary."""

    @app.middleware("http")
    async def governance_auth_middleware(request: Any, call_next: Any) -> Any:
        bind_host = str(getattr(active_settings, "host", "") or "")
        require = auth_required() or (
            bind_host and not is_loopback_host(bind_host)
        )
        if not require:
            return await call_next(request)
        if not auth_token():
            return JSONResponse(
                status_code=503,
                content={
                    "detail": "authentication_required_but_token_missing"
                },
            )
        ok, reason = authenticate(request)
        if not ok:
            return JSONResponse(status_code=401, content={"detail": reason})
        if not origin_allowed(request):
            return JSONResponse(
                status_code=403,
                content={"detail": "origin_not_allowed"},
            )
        if auth_role() == "viewer" and request.method not in {
            "GET",
            "HEAD",
            "OPTIONS",
        }:
            return JSONResponse(
                status_code=403,
                content={"detail": "viewer_role_read_only"},
            )
        return await call_next(request)
