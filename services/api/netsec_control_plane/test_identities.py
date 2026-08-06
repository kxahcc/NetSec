"""Operator-provided test identities and sessions for approved engagements.

Real Web testing needs authenticated sessions (IDOR, authorization and
sensitive-data validation usually require one or two accounts).  Operators can
register test accounts, session cookies or API keys per engagement; the Agent
sees redacted summaries in context and reads the actual secret through a
gated ``test_identity_read`` tool.  Secrets are never returned by list APIs,
never written into events, and are redacted from tool-call records.
"""

from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, ValidationError


TEST_IDENTITY_SCHEMA_VERSION = "netsec.test_identities/1"


class TestIdentityRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    identity_id: str
    engagement_id: str
    label: str = Field(min_length=1, max_length=120)
    kind: str = "login"
    target: str = Field(default="", max_length=2048)
    username: str = Field(default="", max_length=512)
    secret: str = Field(default="", max_length=4096)
    extra: dict[str, Any] = Field(default_factory=dict)
    status: str = "active"
    created_by: str = "operator"
    updated_by: str = "operator"
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    notes: str = Field(default="", max_length=2000)

    def redacted(self) -> dict[str, Any]:
        payload = self.model_dump(mode="json")
        payload["secret"] = "••••••••" if self.secret else ""
        payload["has_secret"] = bool(self.secret)
        return payload


class TestIdentityCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    label: str = Field(min_length=1, max_length=120)
    kind: str = Field(default="login", pattern="^(login|session|api_key)$")
    target: str = Field(default="", max_length=2048)
    username: str = Field(default="", max_length=512)
    secret: str = Field(default="", max_length=4096)
    extra: dict[str, Any] = Field(default_factory=dict)
    notes: str = Field(default="", max_length=2000)
    actor_id: str = Field(default="operator", min_length=1, max_length=120)


class TestIdentityUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    label: str | None = Field(default=None, min_length=1, max_length=120)
    target: str | None = Field(default=None, max_length=2048)
    username: str | None = Field(default=None, max_length=512)
    secret: str | None = Field(default=None, max_length=4096)
    status: str | None = Field(default=None, pattern="^(active|revoked)$")
    notes: str | None = Field(default=None, max_length=2000)
    actor_id: str = Field(default="operator", min_length=1, max_length=120)


class TestIdentityReadRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="agent_worker", min_length=1, max_length=120)
    reason: str = Field(min_length=1, max_length=1200)
    identity_id: str = Field(default="", max_length=160)
    label: str = Field(default="", max_length=120)


class TestIdentityListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement_id: str
    identities: tuple[dict[str, Any], ...] = Field(default_factory=tuple)
    count: int = 0


class TestIdentityReadResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    identity: dict[str, Any]
    event: dict[str, Any] = Field(default_factory=dict)


class TestIdentityMutationResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    identity_id: str
    status: str
    event: dict[str, Any] = Field(default_factory=dict)


class TestIdentityStore:
    """Persisted per-engagement operator-provided test identities."""

    def __init__(self, path: str | Path = "runtime/state/test-identities.json") -> None:
        self.path = Path(path)
        self._lock = threading.RLock()

    def list(self, engagement_id: str) -> tuple[TestIdentityRecord, ...]:
        rows = self._read().identities
        return tuple(
            row
            for row in rows
            if row.engagement_id == engagement_id and row.status != "revoked"
        )

    def get(self, engagement_id: str, identity_id: str) -> TestIdentityRecord | None:
        return next(
            (
                row
                for row in self._read().identities
                if row.identity_id == identity_id and row.engagement_id == engagement_id
            ),
            None,
        )

    def create(self, engagement_id: str, request: TestIdentityCreateRequest) -> TestIdentityRecord:
        record = TestIdentityRecord(
            identity_id=f"identity_{uuid4().hex}",
            engagement_id=engagement_id,
            label=request.label.strip(),
            kind=request.kind,
            target=request.target.strip(),
            username=request.username.strip(),
            secret=request.secret,
            extra=dict(request.extra or {}),
            created_by=request.actor_id,
            notes=request.notes.strip(),
        )
        with self._lock:
            document = self._read()
            rows = list(document.identities)
            rows.append(record)
            self._write(document.model_copy(update={"identities": tuple(rows)}))
        return record

    def update(
        self,
        engagement_id: str,
        identity_id: str,
        request: TestIdentityUpdateRequest,
    ) -> TestIdentityRecord | None:
        with self._lock:
            document = self._read()
            rows = list(document.identities)
            index = next(
                (
                    i
                    for i, row in enumerate(rows)
                    if row.identity_id == identity_id and row.engagement_id == engagement_id
                ),
                None,
            )
            if index is None:
                return None
            current = rows[index]
            changes = request.model_dump(exclude_none=True, exclude={"actor_id"})
            changes.pop("secret", None)
            updated = current.model_copy(
                update={
                    **changes,
                    "updated_at": datetime.now(timezone.utc),
                    "updated_by": request.actor_id,
                }
            )
            rows[index] = updated
            self._write(document.model_copy(update={"identities": tuple(rows)}))
            return updated

    def revoke(self, engagement_id: str, identity_id: str, actor_id: str) -> TestIdentityRecord | None:
        return self.update(
            engagement_id,
            identity_id,
            TestIdentityUpdateRequest(status="revoked", actor_id=actor_id),
        )

    def _read(self) -> Any:
        if not self.path.is_file():
            return _Document(identities=())
        try:
            payload = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return _Document(identities=())
        try:
            return _Document.model_validate(payload)
        except ValidationError:
            return _Document(identities=())

    def _write(self, document: Any) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_suffix(f"{self.path.suffix}.tmp")
        temporary.write_text(
            json.dumps(document.model_dump(mode="json"), ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        temporary.replace(self.path)


class _Document(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = TEST_IDENTITY_SCHEMA_VERSION
    identities: tuple[TestIdentityRecord, ...] = Field(default_factory=tuple)
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
