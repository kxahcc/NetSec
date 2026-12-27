"""HTTP routes for single-admin authentication."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import APIRouter, HTTPException, Request, Response, status
from pydantic import BaseModel, ConfigDict, Field

from .single_admin_auth import (
    AdminPublic,
    AuthAuditLog,
    LoginRateLimiter,
    SESSION_COOKIE_NAME,
    SingleAdminAuth,
)
from .single_admin_auth_guard import request_session_token


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: str = Field(default="admin", min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=200)


class SetupRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    password: str = Field(min_length=8, max_length=200)


class ChangePasswordRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    current_password: str = Field(min_length=1, max_length=200)
    new_password: str = Field(min_length=8, max_length=200)


class AuthStatusResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    auth_enabled: bool
    setup_required: bool = False
    setup_allowed: bool = False
    current_user: AdminPublic | None = None


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def _set_session_cookie(
    response: Response,
    request: Request,
    service: SingleAdminAuth,
    token: str,
) -> None:
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        max_age=service.session_ttl_seconds,
        httponly=True,
        samesite="lax",
        secure=request.url.scheme == "https",
        path="/",
    )


def _clear_session_cookie(response: Response) -> None:
    response.delete_cookie(key=SESSION_COOKIE_NAME, path="/")


def create_auth_router(
    service: SingleAdminAuth,
    *,
    auth_enabled: bool,
    login_rate_limit: int = 10,
    login_rate_window_seconds: int = 900,
    audit_path: str | Path | None = None,
) -> APIRouter:
    router = APIRouter(prefix="/auth", tags=["auth"])
    limiter = LoginRateLimiter(
        max_attempts=login_rate_limit,
        window_seconds=login_rate_window_seconds,
    )
    audit = AuthAuditLog(audit_path) if audit_path is not None else service.audit

    @router.get("/status", response_model=AuthStatusResponse)
    def auth_status(request: Request) -> AuthStatusResponse:
        if not auth_enabled:
            return AuthStatusResponse(auth_enabled=False)
        token = request_session_token(request)
        current = service.resolve_session(token) if token else None
        setup_required = not service.has_admin()
        return AuthStatusResponse(
            auth_enabled=True,
            setup_required=setup_required,
            setup_allowed=setup_required and service.setup_allowed,
            current_user=current,
        )

    @router.post("/setup")
    def setup_admin(request: Request, response: Response, payload: SetupRequest) -> dict[str, Any]:
        if not auth_enabled:
            raise HTTPException(status.HTTP_403_FORBIDDEN, detail="authentication is disabled")
        if not service.setup_allowed:
            raise HTTPException(
                status.HTTP_403_FORBIDDEN,
                detail="admin setup is only available on a loopback bind",
            )
        try:
            user = service.setup(payload.password)
        except FileExistsError:
            raise HTTPException(status.HTTP_409_CONFLICT, detail="admin account already exists") from None
        except (ValueError, PermissionError) as exc:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, detail=str(exc)) from None
        token = service.create_session()
        _set_session_cookie(response, request, service, token)
        audit.record(
            event="auth.setup",
            actor=user.username,
            target=str(user.user_id),
            ip=_client_ip(request),
        )
        return {"user": user.model_dump(mode="json")}

    @router.post("/login")
    def login(request: Request, response: Response, payload: LoginRequest) -> dict[str, Any]:
        if not auth_enabled:
            raise HTTPException(status.HTTP_403_FORBIDDEN, detail="authentication is disabled")
        limiter_key = f"{payload.username.strip().casefold()}:{_client_ip(request)}"
        if not limiter.allow(limiter_key):
            audit.record(
                event="auth.login_blocked",
                actor=payload.username,
                ip=_client_ip(request),
                detail="rate limit exceeded",
            )
            raise HTTPException(
                status.HTTP_429_TOO_MANY_REQUESTS,
                detail="too many login attempts; try again later",
            )
        user = service.authenticate(payload.username, payload.password)
        if user is None:
            limiter.record_failure(limiter_key)
            audit.record(
                event="auth.login_failed",
                actor=payload.username,
                ip=_client_ip(request),
                detail="invalid credentials",
            )
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, detail="invalid credentials")
        limiter.reset(limiter_key)
        token = service.create_session()
        _set_session_cookie(response, request, service, token)
        audit.record(
            event="auth.login",
            actor=user.username,
            target=str(user.user_id),
            ip=_client_ip(request),
        )
        return {
            "user": user.model_dump(mode="json"),
            "expires_in": service.session_ttl_seconds,
        }

    @router.post("/logout")
    def logout(request: Request, response: Response) -> dict[str, bool]:
        token = request_session_token(request)
        current = service.resolve_session(token) if token else None
        if token:
            service.revoke_session(token)
        _clear_session_cookie(response)
        if auth_enabled:
            audit.record(
                event="auth.logout",
                actor=current.username if current is not None else "admin",
                ip=_client_ip(request),
            )
        return {"ok": True}

    @router.get("/me")
    def me(request: Request) -> dict[str, Any]:
        if not auth_enabled:
            raise HTTPException(status.HTTP_403_FORBIDDEN, detail="authentication is disabled")
        current = service.resolve_session(request_session_token(request))
        if current is None:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, detail="authentication required")
        return {"user": current.model_dump(mode="json")}

    @router.post("/password")
    def change_password(
        request: Request,
        response: Response,
        payload: ChangePasswordRequest,
    ) -> dict[str, Any]:
        if not auth_enabled:
            raise HTTPException(status.HTTP_403_FORBIDDEN, detail="authentication is disabled")
        current = service.resolve_session(request_session_token(request))
        if current is None:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, detail="authentication required")
        try:
            service.change_password(payload.current_password, payload.new_password)
        except ValueError as exc:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, detail=str(exc)) from None
        _clear_session_cookie(response)
        audit.record(
            event="auth.password_changed",
            actor=current.username,
            target=str(current.user_id),
            ip=_client_ip(request),
        )
        return {"ok": True, "reauth_required": True}

    return router


__all__ = ["create_auth_router"]
