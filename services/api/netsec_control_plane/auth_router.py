"""FastAPI routes for authentication and user administration."""

from __future__ import annotations

import json
import os
import threading
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from pydantic import BaseModel, ConfigDict, Field

from .auth_users import UserPublic, public_user
from .auth_backend import AuthBackend, SystemAdminUser


class RegisterRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str = Field(min_length=2, max_length=64)
    password: str = Field(min_length=8, max_length=200)
    email: str = Field(default="", max_length=200)


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str = Field(min_length=2, max_length=64)
    password: str = Field(min_length=1, max_length=200)


class RefreshRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    refresh_token: str = Field(min_length=16, max_length=512)


class LogoutRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    refresh_token: str = Field(min_length=16, max_length=512)


class UserCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str = Field(min_length=2, max_length=64)
    password: str = Field(min_length=8, max_length=200)
    role: str = Field(default="user", pattern="^(admin|user|viewer)$")
    email: str = Field(default="", max_length=200)


class UserUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    role: str | None = Field(default=None, pattern="^(admin|user|viewer)$")
    email: str | None = Field(default=None, max_length=200)
    is_active: bool | None = None
    password: str | None = Field(default=None, min_length=8, max_length=200)


class AuthStatusResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")
    auth_enabled: bool
    allow_self_registration: bool
    current_user: UserPublic | None = None
    is_system_mode: bool = False


class AuthAuditLog:
    """Append-only JSONL audit trail for authentication and user management.

    Best-effort: an IO error never blocks authentication itself. Entries are
    small (event, timestamp, actor, target, detail) and the file is exposed to
    admins through ``GET /auth/audit``.
    """

    def __init__(self, path: str | Path = "runtime/state/auth-audit.jsonl") -> None:
        self.path = Path(path)
        self._lock = threading.Lock()

    def record(
        self,
        *,
        event: str,
        actor: str = "",
        target: str = "",
        ip: str = "",
        detail: str = "",
    ) -> None:
        entry = {
            "event": event,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "actor": actor,
            "target": target,
            "ip": ip,
            "detail": detail,
        }
        try:
            with self._lock:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                with self.path.open("a", encoding="utf-8") as handle:
                    handle.write(json.dumps(entry, ensure_ascii=False) + "\n")
        except OSError:
            # Audit must never take authentication down.
            return

    def tail(self, *, limit: int = 100) -> tuple[dict[str, Any], ...]:
        if not self.path.exists():
            return ()
        try:
            lines = self.path.read_text(encoding="utf-8").splitlines()[-max(1, min(limit, 1000)) :]
        except OSError:
            return ()
        entries: list[dict[str, Any]] = []
        for line in lines:
            try:
                payload = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(payload, dict):
                entries.append(payload)
        return tuple(entries)


class LoginRateLimiter:
    """Sliding-window failed-login limiter keyed by (username, client IP)."""

    def __init__(self, *, max_attempts: int = 10, window_seconds: float = 900.0) -> None:
        self.max_attempts = max(1, int(max_attempts))
        self.window_seconds = float(window_seconds)
        self._failures: dict[tuple[str, str], deque[float]] = {}
        self._lock = threading.Lock()

    def allow(self, key: tuple[str, str]) -> bool:
        now = time.monotonic()
        with self._lock:
            window = self._failures.get(key)
            if not window:
                return True
            while window and now - window[0] > self.window_seconds:
                window.popleft()
            if not window:
                self._failures.pop(key, None)
                return True
            return len(window) < self.max_attempts

    def record_failure(self, key: tuple[str, str]) -> None:
        now = time.monotonic()
        with self._lock:
            window = self._failures.setdefault(key, deque())
            while window and now - window[0] > self.window_seconds:
                window.popleft()
            window.append(now)

    def reset(self, key: tuple[str, str]) -> None:
        with self._lock:
            self._failures.pop(key, None)


def require_admin(backend: AuthBackend, current: Any) -> None:
    role = str(getattr(current, "role", "") or "")
    if role != "admin":
        raise HTTPException(status.HTTP_403_FORBIDDEN, detail="admin required")


def create_auth_router(
    backend: AuthBackend,
    *,
    auth_enabled: bool,
    allow_self_registration: bool,
    login_rate_limit: int = 10,
    login_rate_window_seconds: int = 900,
    audit_path: str | Path = "runtime/state/auth-audit.jsonl",
) -> APIRouter:
    router = APIRouter(prefix="/auth", tags=["auth"])
    login_limiter = LoginRateLimiter(max_attempts=login_rate_limit, window_seconds=login_rate_window_seconds)
    audit = AuthAuditLog(audit_path)

    def _client_ip(request: Request) -> str:
        return request.client.host if request.client else ""

    @router.get("/status", response_model=AuthStatusResponse)
    def auth_status(
        authorization: str | None = Header(default=None),
    ) -> AuthStatusResponse:
        current = None
        if authorization:
            try:
                user = backend.resolve_bearer(authorization)
                current = public_user(user)
            except HTTPException:
                current = None
        return AuthStatusResponse(
            auth_enabled=auth_enabled,
            allow_self_registration=allow_self_registration,
            current_user=current,
        )

    @router.post("/register")
    def register(http_request: Request, request: RegisterRequest) -> dict[str, Any]:
        user = backend.register_user(request.username, request.password, email=request.email)
        tokens = backend.issue_tokens(user)
        audit.record(event="auth.register", actor=user.username, target=user.user_id, ip=_client_ip(http_request))
        return {
            "user": public_user(user).model_dump(mode="json"),
            "tokens": tokens.model_dump(mode="json"),
        }

    @router.post("/login")
    def login(http_request: Request, request: LoginRequest) -> dict[str, Any]:
        client_ip = http_request.client.host if http_request.client else "unknown"
        limiter_key = (request.username.strip().lower(), client_ip)
        if not login_limiter.allow(limiter_key):
            audit.record(
                event="auth.login_blocked",
                actor=request.username,
                ip=client_ip,
                detail="rate limit exceeded",
            )
            raise HTTPException(
                status.HTTP_429_TOO_MANY_REQUESTS,
                detail="too many login attempts; try again later",
            )
        try:
            user = backend.authenticate(request.username, request.password)
        except HTTPException:
            login_limiter.record_failure(limiter_key)
            audit.record(
                event="auth.login_failed",
                actor=request.username,
                ip=client_ip,
                detail="invalid credentials",
            )
            raise
        login_limiter.reset(limiter_key)
        audit.record(event="auth.login", actor=user.username, target=user.user_id, ip=client_ip)
        tokens = backend.issue_tokens(user)
        return {
            "user": public_user(user).model_dump(mode="json"),
            "tokens": tokens.model_dump(mode="json"),
        }

    @router.post("/refresh")
    def refresh(http_request: Request, request: RefreshRequest) -> dict[str, Any]:
        tokens = backend.refresh_access(request.refresh_token)
        audit.record(event="auth.refresh", ip=_client_ip(http_request))
        return {"tokens": tokens.model_dump(mode="json")}

    @router.post("/logout")
    def logout(http_request: Request, request: LogoutRequest) -> dict[str, Any]:
        backend.logout(request.refresh_token)
        audit.record(event="auth.logout", ip=_client_ip(http_request))
        return {"ok": True}

    @router.get("/me")
    def me(authorization: str | None = Header(default=None)) -> dict[str, Any]:
        user = backend.resolve_bearer(authorization)
        return {"user": public_user(user).model_dump(mode="json")}

    @router.get("/users")
    def list_users(authorization: str | None = Header(default=None)) -> dict[str, Any]:
        current = backend.resolve_bearer(authorization)
        require_admin(backend, current)
        return {
            "users": [public_user(user).model_dump(mode="json") for user in backend.store.list_users()]
        }

    @router.post("/users", status_code=status.HTTP_201_CREATED)
    def create_user(
        http_request: Request,
        request: UserCreateRequest,
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        current = backend.resolve_bearer(authorization)
        require_admin(backend, current)
        user = backend.create_user_admin(
            username=request.username,
            password=request.password,
            role=request.role,
            email=request.email,
        )
        audit.record(
            event="auth.user_created",
            actor=current.username,
            target=user.username,
            ip=_client_ip(http_request),
            detail=f"role={user.role}",
        )
        return {"user": public_user(user).model_dump(mode="json")}

    @router.patch("/users/{user_id}")
    def update_user(
        http_request: Request,
        user_id: str,
        request: UserUpdateRequest,
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        current = backend.resolve_bearer(authorization)
        require_admin(backend, current)
        target = backend.store.get_user_by_id(user_id)
        if target is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, detail="user not found")
        if target.user_id == current.user_id:
            if request.role is not None and request.role != "admin":
                raise HTTPException(status.HTTP_400_BAD_REQUEST, detail="cannot change your own admin role")
            if request.is_active is False:
                raise HTTPException(status.HTTP_400_BAD_REQUEST, detail="cannot deactivate your own account")
        if request.role is not None and request.role != "admin" and target.role == "admin":
            admin_count = sum(1 for u in backend.store.list_users() if u.role == "admin")
            if admin_count <= 1:
                raise HTTPException(status.HTTP_400_BAD_REQUEST, detail="cannot demote the last admin")
        user = backend.update_user_admin(
            user_id,
            role=request.role,
            email=request.email,
            is_active=request.is_active,
            password=request.password,
        )
        audit.record(
            event="auth.user_updated",
            actor=current.username,
            target=user.username,
            ip=_client_ip(http_request),
            detail=f"role={user.role} active={user.is_active}",
        )
        return {"user": public_user(user).model_dump(mode="json")}

    @router.delete("/users/{user_id}")
    def delete_user(
        http_request: Request,
        user_id: str,
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        current = backend.resolve_bearer(authorization)
        require_admin(backend, current)
        target = backend.store.get_user_by_id(user_id)
        if target is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, detail="user not found")
        if target.user_id == current.user_id:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, detail="cannot delete your own account")
        if target.role == "admin":
            admin_count = sum(1 for u in backend.store.list_users() if u.role == "admin")
            if admin_count <= 1:
                raise HTTPException(status.HTTP_400_BAD_REQUEST, detail="cannot delete the last admin")
        backend.delete_user_admin(user_id)
        audit.record(
            event="auth.user_deleted",
            actor=current.username,
            target=target.username,
            ip=_client_ip(http_request),
        )
        return {"ok": True}

    @router.post("/users/{user_id}:revoke-sessions")
    def revoke_user_sessions(
        http_request: Request,
        user_id: str,
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        current = backend.resolve_bearer(authorization)
        require_admin(backend, current)
        target = backend.store.get_user_by_id(user_id)
        if target is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, detail="user not found")
        backend.store.revoke_user_tokens(user_id)
        audit.record(
            event="auth.sessions_revoked",
            actor=current.username,
            target=target.username,
            ip=_client_ip(http_request),
        )
        return {"ok": True, "user_id": user_id}

    @router.get("/audit")
    def list_audit(
        http_request: Request,
        limit: int = 100,
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        current = backend.resolve_bearer(authorization)
        require_admin(backend, current)
        return {"entries": audit.tail(limit=limit)}

    return router


def legacy_system_admin() -> SystemAdminUser:
    return SystemAdminUser()
