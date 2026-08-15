"""AuthBackend: user store + token service + current-user resolution."""

from __future__ import annotations

import os
from datetime import datetime, timezone
from typing import Any

from fastapi import Depends, HTTPException, Request, status

from .auth_users import (
    AuthConfig,
    AuthTokenPair,
    UserRecord,
    UserStore,
    hash_password,
    make_user_id,
    public_user,
    sha256_token,
    validate_password,
    validate_username,
    verify_password,
)

AUTH_EXEMPT_PREFIXES = ("/auth/", "/health", "/app", "/assets/", "/openapi.json", "/docs", "/redoc")


def _now() -> datetime:
    return datetime.now(timezone.utc)


class AuthBackend:
    """Owns users, token issuance/validation and the current-user dependency."""

    def __init__(self, user_store: UserStore, config: AuthConfig) -> None:
        self.store = user_store
        self.config = config

    # ---- admin bootstrap ----
    def ensure_admin(
        self,
        *,
        username: str,
        password: str | None,
        role: str = "admin",
        dev_default_allowed: bool = False,
        admin_password_env: str = "NETSEC_ADMIN_PASSWORD",
    ) -> UserRecord:
        """Bootstrap the admin account on first startup only.

        Mature bootstrap semantics:
        - An existing admin is NEVER modified implicitly.  Neither
          ``NETSEC_ADMIN_PASSWORD`` nor the development default may change an
          existing password; a differing value is ignored with a warning.
        - ``NETSEC_ADMIN_PASSWORD`` is first-bootstrap only: it creates the
          admin when the user table is empty and is ignored afterwards.
        - First-creation priority:
            1. explicit ``NETSEC_ADMIN_PASSWORD`` (validated, 8+ chars);
            2. explicit local development default ``admin``/``admin`` (only
               when the operator opted in via the dev-default flag and the
               bind address is loopback; bypasses the 8-char rule);
            3. production: a strong random password printed once to the
               console and never persisted to disk or written to logs.
        """

        normalized = validate_username(username)
        existing = self.store.get_user_by_username(normalized)
        if existing is not None:
            if password or os.environ.get(admin_password_env):
                print(
                    "[auth] admin user '%s' already exists; ignoring bootstrap password "
                    "(change it explicitly with --reset-admin-password)" % normalized,
                    flush=True,
                )
            return existing

        env_password = password or os.environ.get(admin_password_env) or ""
        if env_password:
            validate_password(env_password)
            password = env_password
            source = "NETSEC_ADMIN_PASSWORD"
        elif dev_default_allowed:
            # Explicit local-development default; satisfies the 8-char rule so
            # the Web login form accepts it unchanged.
            password = "admin123"
            source = "local development default (admin/admin123)"
        else:
            # Production fallback: strong random password printed once.
            password = _generate_admin_password()
            source = "generated strong random password"
            print(
                "[auth] created admin user '%s' with %s; capture it now - it is "
                "not persisted to disk or written to logs." % (normalized, source),
                flush=True,
            )
            print(f"[auth] generated admin password: {password}", flush=True)

        if source != "generated strong random password":
            print(
                "[auth] created admin user '%s' with %s" % (normalized, source),
                flush=True,
            )
        user = UserRecord(
            user_id=make_user_id(),
            username=normalized,
            password_hash=hash_password(password),
            role=role,
            created_at=_now(),
            updated_at=_now(),
        )
        return self.store.create_user(user)

    def reset_password_admin(self, *, user_id: str, new_password: str) -> UserRecord:
        """Operator-initiated password reset (CLI, loopback only).

        No current-password proof is needed because the operator already has
        console access; the mutation is explicit and revokes every refresh
        token so other sessions must re-authenticate.
        """

        user = self.store.get_user_by_id(user_id)
        if user is None or not user.is_active:
            raise HTTPException(status.HTTP_404_NOT_FOUND, detail="user not found")
        validate_password(new_password)
        user.password_hash = hash_password(new_password)
        user.updated_at = _now()
        updated = self.store.update_user(user)
        self.store.revoke_user_tokens(user_id)
        return updated

    # ---- login / register / refresh ----
    def authenticate(self, username: str, password: str) -> UserRecord:
        user = self.store.get_user_by_username(username)
        if user is None or not user.is_active:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, detail="invalid credentials")
        if not verify_password(password, user.password_hash):
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, detail="invalid credentials")
        user.last_login_at = _now()
        self.store.update_user(user)
        return user

    def issue_tokens(self, user: UserRecord) -> AuthTokenPair:
        access = self.config.tokens.issue_access(user)
        refresh = self.config.tokens.issue_refresh(user)
        self.store.record_refresh_token(
            sha256_token(refresh),
            user_id=user.user_id,
            expires_at=self.config.tokens.refresh_expires_at(refresh),
        )
        return AuthTokenPair(access_token=access, refresh_token=refresh)

    def register_user(self, username: str, password: str, *, role: str = "user", email: str = "") -> UserRecord:
        if not self.config.allow_self_registration:
            raise HTTPException(status.HTTP_403_FORBIDDEN, detail="self-registration is disabled")
        normalized = validate_username(username)
        validate_password(password)
        if self.store.get_user_by_username(normalized) is not None:
            raise HTTPException(status.HTTP_409_CONFLICT, detail="username already exists")
        user = UserRecord(
            user_id=make_user_id(),
            username=normalized,
            password_hash=hash_password(password),
            role=role,
            email=email,
            created_at=_now(),
            updated_at=_now(),
        )
        return self.store.create_user(user)

    def refresh_access(self, refresh_token: str) -> AuthTokenPair:
        token_hash = sha256_token(refresh_token)
        if not self.store.refresh_token_valid(token_hash):
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, detail="invalid refresh token")
        try:
            payload = self.config.tokens.decode(refresh_token, expected_type="refresh")
        except Exception as exc:
            self.store.revoke_refresh_token(token_hash)
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, detail="invalid refresh token") from exc
        user = self.store.get_user_by_id(str(payload.get("sub") or ""))
        if user is None or not user.is_active:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, detail="user unavailable")
        # rotate: revoke the presented token, issue a new pair
        self.store.revoke_refresh_token(token_hash)
        return self.issue_tokens(user)

    def logout(self, refresh_token: str) -> None:
        self.store.revoke_refresh_token(sha256_token(refresh_token))

    def create_user_admin(self, *, username: str, password: str, role: str = "user", email: str = "") -> UserRecord:
        normalized = validate_username(username)
        validate_password(password)
        if role not in {"admin", "user", "viewer"}:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, detail="invalid role")
        if self.store.get_user_by_username(normalized) is not None:
            raise HTTPException(status.HTTP_409_CONFLICT, detail="username already exists")
        user = UserRecord(
            user_id=make_user_id(),
            username=normalized,
            password_hash=hash_password(password),
            role=role,
            email=email,
            created_at=_now(),
            updated_at=_now(),
        )
        return self.store.create_user(user)

    # ---- admin user management ----
    def update_user_admin(
        self,
        user_id: str,
        *,
        role: str | None = None,
        email: str | None = None,
        is_active: bool | None = None,
        password: str | None = None,
    ) -> UserRecord:
        user = self.store.get_user_by_id(user_id)
        if user is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, detail="user not found")
        if role is not None:
            if role not in {"admin", "user", "viewer"}:
                raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, detail="invalid role")
            user.role = role  # type: ignore[assignment]
        if email is not None:
            if len(email) > 200:
                raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, detail="email too long")
            user.email = email
        if is_active is not None:
            user.is_active = is_active
        if password:
            validate_password(password)
            user.password_hash = hash_password(password)
        return self.store.update_user(user)

    def delete_user_admin(self, user_id: str) -> None:
        if not self.store.delete_user(user_id):
            raise HTTPException(status.HTTP_404_NOT_FOUND, detail="user not found")
        self.store.revoke_user_tokens(user_id)

    # ---- current-user resolution ----
    def resolve_bearer(self, authorization: str | None) -> UserRecord:
        if not authorization or not authorization.lower().startswith("bearer "):
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, detail="missing bearer token")
        token = authorization.split(" ", 1)[1].strip()
        try:
            payload = self.config.tokens.decode(token, expected_type="access")
        except Exception as exc:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, detail="invalid or expired token") from exc
        user = self.store.get_user_by_id(str(payload.get("sub") or ""))
        if user is None or not user.is_active:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, detail="user unavailable")
        return user


class SystemAdminUser:
    """Legacy no-auth mode: every request acts as the system admin."""

    def __init__(self, username: str = "admin") -> None:
        self.user_id = "system-admin"
        self.username = username
        self.role = "admin"
        self.email = ""
        self.is_active = True


def auth_exempt_path(path: str) -> bool:
    return any(path.startswith(prefix) for prefix in AUTH_EXEMPT_PREFIXES)


def _generate_admin_password() -> str:
    import secrets

    return secrets.token_urlsafe(18)
