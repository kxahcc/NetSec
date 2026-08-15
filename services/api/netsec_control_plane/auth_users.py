"""User accounts, password hashing and JWT tokens for multi-tenant auth.

This module is intentionally separate from ``auth.py`` (the legacy static
bearer-token gate G70).  User-based authentication adds real accounts,
argon2id password hashing and JWT access/refresh tokens on top.
"""

from __future__ import annotations

import hashlib
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any, Literal, Protocol

import jwt as pyjwt
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

from pydantic import BaseModel, ConfigDict, Field

UserRole = Literal["admin", "user", "viewer"]

_argon2_hasher = PasswordHasher()


class UserRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    user_id: str = Field(min_length=1, max_length=120)
    username: str = Field(min_length=2, max_length=64)
    password_hash: str = Field(min_length=1)
    role: UserRole = "user"
    email: str = Field(default="", max_length=200)
    is_active: bool = True
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    last_login_at: datetime | None = None


class AuthTokenPair(BaseModel):
    model_config = ConfigDict(extra="forbid")

    access_token: str
    refresh_token: str
    token_type: Literal["bearer"] = "bearer"
    expires_in: int = 3600


class UserPublic(BaseModel):
    model_config = ConfigDict(extra="forbid")

    user_id: str
    username: str
    role: UserRole
    email: str = ""
    is_active: bool = True
    last_login_at: datetime | None = None
    created_at: datetime


class UserStore(Protocol):
    def create_user(self, user: UserRecord) -> UserRecord: ...
    def get_user_by_id(self, user_id: str) -> UserRecord | None: ...
    def get_user_by_username(self, username: str) -> UserRecord | None: ...
    def update_user(self, user: UserRecord) -> UserRecord: ...
    def list_users(self) -> tuple[UserRecord, ...]: ...
    def delete_user(self, user_id: str) -> bool: ...
    def revoke_refresh_token(self, token_hash: str) -> None: ...
    def revoke_user_tokens(self, user_id: str) -> None: ...
    def refresh_token_valid(self, token_hash: str) -> bool: ...
    def record_refresh_token(self, token_hash: str, *, user_id: str, expires_at: datetime) -> None: ...
    def count_users(self) -> int: ...


def hash_password(password: str) -> str:
    return _argon2_hasher.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return _argon2_hasher.verify(password_hash, password)
    except (VerifyMismatchError, ValueError):
        return False


def sha256_token(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


class AuthTokenService:
    """JWT signing/verification with a persisted random secret."""

    def __init__(self, secret: str, *, access_ttl_seconds: int = 3600, refresh_ttl_days: int = 7) -> None:
        self._secret = secret
        self.access_ttl_seconds = access_ttl_seconds
        self.refresh_ttl = timedelta(days=refresh_ttl_days)

    def issue_access(self, user: UserRecord) -> str:
        now = datetime.now(timezone.utc)
        payload = {
            "sub": user.user_id,
            "username": user.username,
            "role": user.role,
            "typ": "access",
            "iat": int(now.timestamp()),
            "exp": int((now + timedelta(seconds=self.access_ttl_seconds)).timestamp()),
        }
        return pyjwt.encode(payload, self._secret, algorithm="HS256")

    def issue_refresh(self, user: UserRecord) -> str:
        now = datetime.now(timezone.utc)
        payload = {
            "sub": user.user_id,
            "typ": "refresh",
            "jti": secrets.token_hex(16),
            "iat": int(now.timestamp()),
            "exp": int((now + self.refresh_ttl).timestamp()),
        }
        return pyjwt.encode(payload, self._secret, algorithm="HS256")

    def decode(self, token: str, *, expected_type: str | None = None) -> dict[str, Any]:
        payload = pyjwt.decode(token, self._secret, algorithms=["HS256"])
        if expected_type and str(payload.get("typ") or "") != expected_type:
            raise ValueError("unexpected token type")
        return payload

    def refresh_expires_at(self, token: str) -> datetime:
        payload = self.decode(token, expected_type="refresh")
        return datetime.fromtimestamp(int(payload["exp"]), tz=timezone.utc)


def validate_username(value: str) -> str:
    text = value.strip().lower()
    if len(text) < 2 or len(text) > 64:
        raise ValueError("username must be 2-64 characters")
    allowed = set("abcdefghijklmnopqrstuvwxyz0123456789._-")
    normalized = "".join(ch for ch in text if ch in allowed)
    if normalized != text or any(ch in value for ch in (" ", "/", "\\")):
        raise ValueError("username may only contain a-z 0-9 . _ -")
    return normalized


def validate_password(value: str) -> None:
    if len(value) < 8:
        raise ValueError("password must be at least 8 characters")
    if len(value) > 200:
        raise ValueError("password too long")


def make_user_id() -> str:
    return f"user_{secrets.token_hex(12)}"


class AuthConfig:
    def __init__(
        self,
        *,
        secret: str,
        allow_self_registration: bool = False,
        access_ttl_seconds: int = 3600,
        refresh_ttl_days: int = 7,
    ) -> None:
        self.secret = secret
        self.allow_self_registration = allow_self_registration
        self.tokens = AuthTokenService(
            secret,
            access_ttl_seconds=access_ttl_seconds,
            refresh_ttl_days=refresh_ttl_days,
        )


def public_user(user: UserRecord) -> UserPublic:
    return UserPublic(
        user_id=user.user_id,
        username=user.username,
        role=user.role,
        email=user.email,
        is_active=user.is_active,
        last_login_at=user.last_login_at,
        created_at=user.created_at,
    )
