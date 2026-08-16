"""SQLAlchemy and in-memory UserStore implementations."""

from __future__ import annotations

import secrets
from datetime import datetime, timezone

from sqlalchemy import Column, DateTime, Integer, String, Table, delete, select
from sqlalchemy.engine import Engine

from .auth_users import UserRecord, sha256_token


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _utc_aware(value: datetime | None) -> datetime | None:
    """Normalize SQLite-read datetimes to timezone-aware UTC.

    SQLite stores DateTime(timezone=True) columns without a timezone offset,
    so comparisons against ``datetime.now(timezone.utc)`` would otherwise
    raise ``TypeError: can't compare offset-naive and offset-aware``.
    """
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


class SqlUserStore:
    """User + refresh-token tables sharing the control-plane engine."""

    def __init__(self, engine: Engine) -> None:
        self.engine = engine
        self.metadata = self._build_metadata()
        self.metadata.create_all(engine)

    def _build_metadata(self):
        from sqlalchemy import MetaData

        metadata = MetaData()
        Table(
            "auth_users",
            metadata,
            Column("user_id", String(120), primary_key=True),
            Column("username", String(64), nullable=False, unique=True),
            Column("password_hash", String(512), nullable=False),
            Column("role", String(32), nullable=False),
            Column("email", String(200), nullable=False, server_default=""),
            Column("is_active", Integer, nullable=False, server_default="1"),
            Column("created_at", DateTime(timezone=True), nullable=False),
            Column("updated_at", DateTime(timezone=True), nullable=False),
            Column("last_login_at", DateTime(timezone=True), nullable=True),
        )
        Table(
            "auth_refresh_tokens",
            metadata,
            Column("token_hash", String(64), primary_key=True),
            Column("user_id", String(120), nullable=False),
            Column("expires_at", DateTime(timezone=True), nullable=False),
            Column("created_at", DateTime(timezone=True), nullable=False),
        )
        return metadata

    def _row_to_user(self, row) -> UserRecord | None:
        if row is None:
            return None
        return UserRecord(
            user_id=row.user_id,
            username=row.username,
            password_hash=row.password_hash,
            role=row.role,
            email=row.email or "",
            is_active=bool(row.is_active),
            created_at=row.created_at,
            updated_at=row.updated_at,
            last_login_at=row.last_login_at,
        )

    def create_user(self, user: UserRecord) -> UserRecord:
        with self.engine.begin() as conn:
            conn.execute(
                self.metadata.tables["auth_users"].insert().values(
                    user_id=user.user_id,
                    username=user.username,
                    password_hash=user.password_hash,
                    role=user.role,
                    email=user.email,
                    is_active=1 if user.is_active else 0,
                    created_at=user.created_at,
                    updated_at=user.updated_at,
                    last_login_at=user.last_login_at,
                )
            )
        return user

    def get_user_by_id(self, user_id: str) -> UserRecord | None:
        with self.engine.connect() as conn:
            row = conn.execute(
                select(self.metadata.tables["auth_users"]).where(
                    self.metadata.tables["auth_users"].c.user_id == user_id
                )
            ).mappings().first()
        return self._row_to_user(row)

    def get_user_by_username(self, username: str) -> UserRecord | None:
        with self.engine.connect() as conn:
            row = conn.execute(
                select(self.metadata.tables["auth_users"]).where(
                    self.metadata.tables["auth_users"].c.username == username.lower()
                )
            ).mappings().first()
        return self._row_to_user(row)

    def update_user(self, user: UserRecord) -> UserRecord:
        user.updated_at = _now()
        with self.engine.begin() as conn:
            conn.execute(
                self.metadata.tables["auth_users"].update()
                .where(self.metadata.tables["auth_users"].c.user_id == user.user_id)
                .values(
                    username=user.username,
                    password_hash=user.password_hash,
                    role=user.role,
                    email=user.email,
                    is_active=1 if user.is_active else 0,
                    updated_at=user.updated_at,
                    last_login_at=user.last_login_at,
                )
            )
        return user

    def list_users(self) -> tuple[UserRecord, ...]:
        with self.engine.connect() as conn:
            rows = conn.execute(
                select(self.metadata.tables["auth_users"]).order_by(
                    self.metadata.tables["auth_users"].c.username
                )
            ).mappings().all()
        return tuple(self._row_to_user(row) for row in rows if row is not None)

    def delete_user(self, user_id: str) -> bool:
        with self.engine.begin() as conn:
            result = conn.execute(
                delete(self.metadata.tables["auth_users"]).where(
                    self.metadata.tables["auth_users"].c.user_id == user_id
                )
            )
            return result.rowcount > 0

    def count_users(self) -> int:
        from sqlalchemy import func

        with self.engine.connect() as conn:
            return int(
                conn.execute(
                    select(func.count()).select_from(self.metadata.tables["auth_users"])
                ).scalar() or 0
            )

    # refresh tokens
    def record_refresh_token(self, token_hash: str, *, user_id: str, expires_at: datetime) -> None:
        with self.engine.begin() as conn:
            conn.execute(
                self.metadata.tables["auth_refresh_tokens"].insert().values(
                    token_hash=token_hash,
                    user_id=user_id,
                    expires_at=expires_at,
                    created_at=_now(),
                )
            )

    def refresh_token_valid(self, token_hash: str) -> bool:
        with self.engine.connect() as conn:
            row = conn.execute(
                select(self.metadata.tables["auth_refresh_tokens"]).where(
                    self.metadata.tables["auth_refresh_tokens"].c.token_hash == token_hash
                )
            ).mappings().first()
        if row is None:
            return False
        expires_at = _utc_aware(row.expires_at)
        return expires_at is not None and datetime.now(timezone.utc) < expires_at

    def revoke_refresh_token(self, token_hash: str) -> None:
        with self.engine.begin() as conn:
            conn.execute(
                delete(self.metadata.tables["auth_refresh_tokens"]).where(
                    self.metadata.tables["auth_refresh_tokens"].c.token_hash == token_hash
                )
            )

    def revoke_user_tokens(self, user_id: str) -> None:
        with self.engine.begin() as conn:
            conn.execute(
                delete(self.metadata.tables["auth_refresh_tokens"]).where(
                    self.metadata.tables["auth_refresh_tokens"].c.user_id == user_id
                )
            )


class InMemoryUserStore:
    """Thread-safe in-memory user store for tests and demo mode."""

    def __init__(self) -> None:
        self._users: dict[str, UserRecord] = {}
        self._by_username: dict[str, str] = {}
        self._refresh: dict[str, dict[str, Any]] = {}
        self._lock = __import__("threading").Lock()

    def create_user(self, user: UserRecord) -> UserRecord:
        with self._lock:
            self._users[user.user_id] = user
            self._by_username[user.username.lower()] = user.user_id
        return user

    def get_user_by_id(self, user_id: str) -> UserRecord | None:
        with self._lock:
            return self._users.get(user_id)

    def get_user_by_username(self, username: str) -> UserRecord | None:
        with self._lock:
            uid = self._by_username.get(username.lower())
            return self._users.get(uid) if uid else None

    def update_user(self, user: UserRecord) -> UserRecord:
        with self._lock:
            old = self._users.get(user.user_id)
            if old is not None and old.username.lower() != user.username.lower():
                self._by_username.pop(old.username.lower(), None)
            user.updated_at = _now()
            self._users[user.user_id] = user
            self._by_username[user.username.lower()] = user.user_id
        return user

    def list_users(self) -> tuple[UserRecord, ...]:
        with self._lock:
            return tuple(sorted(self._users.values(), key=lambda u: u.username))

    def delete_user(self, user_id: str) -> bool:
        with self._lock:
            user = self._users.pop(user_id, None)
            if user is None:
                return False
            self._by_username.pop(user.username.lower(), None)
            return True

    def count_users(self) -> int:
        with self._lock:
            return len(self._users)

    def record_refresh_token(self, token_hash: str, *, user_id: str, expires_at: datetime) -> None:
        with self._lock:
            self._refresh[token_hash] = {"user_id": user_id, "expires_at": expires_at}

    def refresh_token_valid(self, token_hash: str) -> bool:
        with self._lock:
            row = self._refresh.get(token_hash)
            if row is None:
                return False
            return datetime.now(timezone.utc) < row["expires_at"]

    def revoke_refresh_token(self, token_hash: str) -> None:
        with self._lock:
            self._refresh.pop(token_hash, None)

    def revoke_user_tokens(self, user_id: str) -> None:
        with self._lock:
            for token_hash in [k for k, v in self._refresh.items() if v["user_id"] == user_id]:
                self._refresh.pop(token_hash, None)


from typing import Any  # noqa: E402

def generate_auth_secret() -> str:
    return secrets.token_urlsafe(48)
