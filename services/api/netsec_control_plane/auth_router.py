"""FastAPI routes for authentication and user administration."""

from __future__ import annotations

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


def require_admin(backend: AuthBackend, current: Any) -> None:
    role = str(getattr(current, "role", "") or "")
    if role != "admin":
        raise HTTPException(status.HTTP_403_FORBIDDEN, detail="admin required")


def create_auth_router(backend: AuthBackend, *, auth_enabled: bool, allow_self_registration: bool) -> APIRouter:
    router = APIRouter(prefix="/auth", tags=["auth"])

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
    def register(request: RegisterRequest) -> dict[str, Any]:
        user = backend.register_user(request.username, request.password, email=request.email)
        tokens = backend.issue_tokens(user)
        return {
            "user": public_user(user).model_dump(mode="json"),
            "tokens": tokens.model_dump(mode="json"),
        }

    @router.post("/login")
    def login(request: LoginRequest) -> dict[str, Any]:
        user = backend.authenticate(request.username, request.password)
        tokens = backend.issue_tokens(user)
        return {
            "user": public_user(user).model_dump(mode="json"),
            "tokens": tokens.model_dump(mode="json"),
        }

    @router.post("/refresh")
    def refresh(request: RefreshRequest) -> dict[str, Any]:
        tokens = backend.refresh_access(request.refresh_token)
        return {"tokens": tokens.model_dump(mode="json")}

    @router.post("/logout")
    def logout(request: LogoutRequest) -> dict[str, Any]:
        backend.logout(request.refresh_token)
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
        return {"user": public_user(user).model_dump(mode="json")}

    @router.patch("/users/{user_id}")
    def update_user(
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
        return {"user": public_user(user).model_dump(mode="json")}

    @router.delete("/users/{user_id}")
    def delete_user(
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
        return {"ok": True}

    return router


def legacy_system_admin() -> SystemAdminUser:
    return SystemAdminUser()
