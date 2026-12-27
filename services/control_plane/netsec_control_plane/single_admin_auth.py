"""Single-admin authentication backed by the Runtime V3 SQLite database."""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import sqlite3
import threading
import time
from collections import deque
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from pydantic import BaseModel, ConfigDict


SESSION_COOKIE_NAME = "netsec_session"
ADMIN_USER_ID = "admin"
MIN_PASSWORD_LENGTH = 8
MAX_PASSWORD_LENGTH = 200

_password_hasher = PasswordHasher()


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class AdminPublic(BaseModel):
    model_config = ConfigDict(extra="forbid")

    user_id: str = ADMIN_USER_ID
    username: str
    is_active: bool = True
    created_at: datetime
    last_login_at: datetime | None = None


def validate_admin_username(value: str) -> str:
    username = str(value or "").strip()
    if not username:
        raise ValueError("admin username is required")
    if len(username) > 64 or any(char.isspace() for char in username):
        raise ValueError("admin username must be at most 64 non-whitespace characters")
    return username


def validate_password(value: str) -> None:
    password = str(value or "")
    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValueError(f"password must be at least {MIN_PASSWORD_LENGTH} characters")
    if len(password) > MAX_PASSWORD_LENGTH:
        raise ValueError("password too long")


def hash_password(password: str) -> str:
    validate_password(password)
    return _password_hasher.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return bool(_password_hasher.verify(password_hash, str(password or "")))
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def token_digest(token: str) -> str:
    return hashlib.sha256(str(token or "").encode("utf-8")).hexdigest()


class LoginRateLimiter:
    """Small in-memory failed-login limiter keyed by client address."""

    def __init__(self, *, max_attempts: int = 10, window_seconds: int = 900) -> None:
        self._max_attempts = max(1, int(max_attempts))
        self._window_seconds = max(1, int(window_seconds))
        self._attempts: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def _prune(self, key: str, now: float) -> deque[float]:
        attempts = self._attempts.setdefault(key, deque())
        cutoff = now - self._window_seconds
        while attempts and attempts[0] <= cutoff:
            attempts.popleft()
        return attempts

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        with self._lock:
            attempts = self._prune(key, now)
            return len(attempts) < self._max_attempts

    def record_failure(self, key: str) -> None:
        now = time.monotonic()
        with self._lock:
            self._prune(key, now).append(now)

    def reset(self, key: str) -> None:
        with self._lock:
            self._attempts.pop(key, None)


class AuthAuditLog:
    def __init__(self, path: str | Path) -> None:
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
        payload = {
            "event": str(event),
            "actor": str(actor or ""),
            "target": str(target or ""),
            "ip": str(ip or ""),
            "detail": str(detail or "")[:800],
            "at": utc_now().isoformat(),
        }
        try:
            with self._lock:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                with self.path.open("a", encoding="utf-8") as stream:
                    stream.write(json.dumps(payload, ensure_ascii=False) + "\n")
        except OSError:
            return


class SingleAdminAuth:
    """Persist one admin password hash and opaque browser session tokens."""

    def __init__(
        self,
        database_path: str | Path,
        *,
        username: str = "admin",
        session_ttl_seconds: int = 7 * 24 * 3600,
        setup_allowed: bool = True,
        audit_path: str | Path = "runtime/state/auth-audit.jsonl",
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.database_path = Path(database_path).expanduser().resolve()
        self.username = validate_admin_username(username)
        self.session_ttl_seconds = max(300, int(session_ttl_seconds))
        self.setup_allowed = bool(setup_allowed)
        self.audit = AuthAuditLog(audit_path)
        self._clock = clock or time.time
        self._lock = threading.RLock()

    def _connect(self) -> sqlite3.Connection:
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(self.database_path, timeout=30.0)
        connection.row_factory = sqlite3.Row
        return connection

    def _ensure_schema(self) -> None:
        with self._lock, closing(self._connect()) as connection, connection:
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS auth_admin (
                    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                    username TEXT NOT NULL,
                    password_hash TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL,
                    last_login_at INTEGER
                );
                CREATE TABLE IF NOT EXISTS auth_sessions (
                    token_hash TEXT PRIMARY KEY,
                    expires_at INTEGER NOT NULL,
                    created_at INTEGER NOT NULL
                );
                """
            )

    @staticmethod
    def _public_from_row(row: sqlite3.Row) -> AdminPublic:
        created = datetime.fromtimestamp(int(row["created_at"]), tz=timezone.utc)
        last_login = (
            datetime.fromtimestamp(int(row["last_login_at"]), tz=timezone.utc)
            if row["last_login_at"] is not None
            else None
        )
        return AdminPublic(
            username=str(row["username"]),
            created_at=created,
            last_login_at=last_login,
        )

    def has_admin(self) -> bool:
        self._ensure_schema()
        with self._lock, closing(self._connect()) as connection:
            row = connection.execute(
                "SELECT 1 FROM auth_admin WHERE singleton = 1"
            ).fetchone()
        return row is not None

    def bootstrap_from_environment(
        self,
        *,
        password_env: str = "NETSEC_ADMIN_PASSWORD",
    ) -> bool:
        if self.has_admin():
            return False
        password = os.environ.get(str(password_env or ""), "")
        if password:
            validate_password(password)
            self._create_admin(password)
            return True
        if not self.setup_allowed:
            raise RuntimeError(
                f"{password_env} is required before exposing authentication on a non-loopback address"
            )
        return False

    def _create_admin(self, password: str) -> AdminPublic:
        self._ensure_schema()
        password_hash = hash_password(password)
        now = int(self._clock())
        with self._lock, closing(self._connect()) as connection, connection:
            connection.execute("BEGIN IMMEDIATE")
            existing = connection.execute(
                "SELECT 1 FROM auth_admin WHERE singleton = 1"
            ).fetchone()
            if existing is not None:
                raise FileExistsError("admin account already exists")
            connection.execute(
                """
                INSERT INTO auth_admin(singleton, username, password_hash, created_at, updated_at)
                VALUES (1, ?, ?, ?, ?)
                """,
                (self.username, password_hash, now, now),
            )
        return AdminPublic(username=self.username, created_at=utc_now())

    def setup(self, password: str) -> AdminPublic:
        if not self.setup_allowed:
            raise PermissionError("browser admin setup is only allowed on a loopback bind")
        validate_password(password)
        return self._create_admin(password)

    def authenticate(self, username: str, password: str) -> AdminPublic | None:
        self._ensure_schema()
        with self._lock, closing(self._connect()) as connection, connection:
            row = connection.execute(
                "SELECT * FROM auth_admin WHERE singleton = 1"
            ).fetchone()
            if row is None:
                return None
            if str(row["username"]).casefold() != str(username or "").strip().casefold():
                return None
            if not verify_password(password, str(row["password_hash"])):
                return None
            now = int(self._clock())
            password_hash = str(row["password_hash"])
            if _password_hasher.check_needs_rehash(password_hash):
                password_hash = hash_password(password)
            connection.execute(
                "UPDATE auth_admin SET password_hash = ?, last_login_at = ?, updated_at = ? WHERE singleton = 1",
                (password_hash, now, now),
            )
        return AdminPublic(
            username=str(row["username"]),
            created_at=datetime.fromtimestamp(int(row["created_at"]), tz=timezone.utc),
            last_login_at=datetime.fromtimestamp(now, tz=timezone.utc),
        )

    def change_password(self, current_password: str, new_password: str) -> None:
        validate_password(new_password)
        self._ensure_schema()
        with self._lock, closing(self._connect()) as connection, connection:
            row = connection.execute(
                "SELECT password_hash FROM auth_admin WHERE singleton = 1"
            ).fetchone()
            if row is None or not verify_password(current_password, str(row["password_hash"])):
                raise ValueError("current password is invalid")
            now = int(self._clock())
            connection.execute(
                "UPDATE auth_admin SET password_hash = ?, updated_at = ? WHERE singleton = 1",
                (hash_password(new_password), now),
            )
            connection.execute("DELETE FROM auth_sessions")

    def create_session(self) -> str:
        self._ensure_schema()
        token = secrets.token_urlsafe(32)
        now = int(self._clock())
        expires_at = now + self.session_ttl_seconds
        with self._lock, closing(self._connect()) as connection, connection:
            connection.execute(
                "DELETE FROM auth_sessions WHERE expires_at <= ?",
                (now,),
            )
            connection.execute(
                "INSERT INTO auth_sessions(token_hash, expires_at, created_at) VALUES (?, ?, ?)",
                (token_digest(token), expires_at, now),
            )
        return token

    def resolve_session(self, token: str) -> AdminPublic | None:
        if not token:
            return None
        self._ensure_schema()
        digest = token_digest(token)
        now = int(self._clock())
        with self._lock, closing(self._connect()) as connection, connection:
            session = connection.execute(
                "SELECT expires_at FROM auth_sessions WHERE token_hash = ?",
                (digest,),
            ).fetchone()
            if session is None:
                return None
            if int(session["expires_at"]) <= now:
                connection.execute(
                    "DELETE FROM auth_sessions WHERE token_hash = ?",
                    (digest,),
                )
                return None
            row = connection.execute(
                "SELECT * FROM auth_admin WHERE singleton = 1"
            ).fetchone()
        return self._public_from_row(row) if row is not None else None

    def revoke_session(self, token: str) -> None:
        if not token:
            return
        self._ensure_schema()
        with self._lock, closing(self._connect()) as connection, connection:
            connection.execute(
                "DELETE FROM auth_sessions WHERE token_hash = ?",
                (token_digest(token),),
            )

    def revoke_all_sessions(self) -> None:
        self._ensure_schema()
        with self._lock, closing(self._connect()) as connection, connection:
            connection.execute("DELETE FROM auth_sessions")


__all__ = [
    "ADMIN_USER_ID",
    "AdminPublic",
    "AuthAuditLog",
    "LoginRateLimiter",
    "SESSION_COOKIE_NAME",
    "SingleAdminAuth",
    "hash_password",
    "validate_admin_username",
    "validate_password",
    "verify_password",
]
