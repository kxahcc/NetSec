"""Rules of Engagement (RoE) for real targets.

An engagement binds its authorization into a durable RoE: allowed scope
roots, denied patterns, allowed HTTP methods, maximum destructive score,
and whether authenticated testing / canaries / OOB callbacks are permitted.
The platform denies any action outside the RoE at the control-plane layer,
so agents cannot drift out of the authorized boundary.
"""

from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from .action_governance import classify_action
from .web_traffic import url_allowed_by_scope


ROE_SCHEMA_VERSION = "netsec.roe/1"
RoEStatus = Literal["active", "paused", "expired"]


class RoERecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    roe_id: str
    engagement_id: str
    scope_roots: tuple[str, ...] = Field(default_factory=tuple)
    denied_patterns: tuple[str, ...] = Field(default_factory=tuple)
    proof_channels: tuple[str, ...] = Field(default_factory=tuple)
    allowed_methods: tuple[str, ...] = Field(default_factory=lambda: ("GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"))
    destructive_max_score: int = Field(default=4, ge=0, le=4)
    allow_authenticated: bool = True
    allow_canary: bool = True
    allow_oob: bool = True
    time_window_start: datetime | None = None
    time_window_end: datetime | None = None
    notes: str = Field(default="", max_length=4000)
    status: RoEStatus = "active"
    created_by: str = "operator"
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class RoECreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="operator", min_length=1, max_length=120)
    scope_roots: tuple[str, ...] = Field(min_length=1)
    denied_patterns: tuple[str, ...] = Field(default_factory=tuple)
    proof_channels: tuple[str, ...] = Field(default_factory=tuple)
    allowed_methods: tuple[str, ...] = Field(default_factory=lambda: ("GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"))
    destructive_max_score: int = Field(default=4, ge=0, le=4)
    allow_authenticated: bool = True
    allow_canary: bool = True
    allow_oob: bool = True
    time_window_start: datetime | None = None
    time_window_end: datetime | None = None
    notes: str = Field(default="", max_length=4000)


class RoECheckRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="agent_worker", min_length=1, max_length=120)
    tool_id: str = Field(min_length=1, max_length=200)
    arguments: dict[str, Any] = Field(default_factory=dict)


class RoECheckResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    allowed: bool
    reasons: tuple[str, ...] = Field(default_factory=tuple)
    destructive_score: int = 0
    requires_gate: bool = False
    roe_status: str = "active"


class RoEResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = ROE_SCHEMA_VERSION
    engagement_id: str
    roe: dict[str, Any] | None = None


class RoEStore:
    """Persisted Rules of Engagement (JSON, thread-safe)."""

    def __init__(self, path: str | Path = "runtime/state/roe.json") -> None:
        self.path = Path(path)
        self._lock = threading.RLock()

    def upsert(self, engagement_id: str, request: RoECreateRequest) -> RoERecord:
        now = datetime.now(timezone.utc)
        with self._lock:
            document = self._read()
            rows = list(document.records)
            existing = next(
                (
                    row
                    for row in rows
                    if row.engagement_id == engagement_id and row.status == "active"
                ),
                None,
            )
            if existing is not None:
                updated = existing.model_copy(
                    update={
                        "scope_roots": request.scope_roots,
                        "denied_patterns": request.denied_patterns,
                        "proof_channels": tuple(sorted(set(request.proof_channels))),
                        "allowed_methods": request.allowed_methods,
                        "destructive_max_score": request.destructive_max_score,
                        "allow_authenticated": request.allow_authenticated,
                        "allow_canary": request.allow_canary,
                        "allow_oob": request.allow_oob,
                        "time_window_start": request.time_window_start,
                        "time_window_end": request.time_window_end,
                        "notes": request.notes,
                        "updated_at": now,
                    }
                )
                index = next(
                    i for i, row in enumerate(rows) if row.roe_id == existing.roe_id
                )
                rows[index] = updated
                self._write(document.model_copy(update={"records": tuple(rows)}))
                return updated
            record = RoERecord(
                roe_id=f"roe_{uuid4().hex[:16]}",
                engagement_id=engagement_id,
                scope_roots=request.scope_roots,
                denied_patterns=request.denied_patterns,
                proof_channels=tuple(sorted(set(request.proof_channels))),
                allowed_methods=request.allowed_methods,
                destructive_max_score=request.destructive_max_score,
                allow_authenticated=request.allow_authenticated,
                allow_canary=request.allow_canary,
                allow_oob=request.allow_oob,
                time_window_start=request.time_window_start,
                time_window_end=request.time_window_end,
                notes=request.notes,
                created_by=request.actor_id,
            )
            rows.append(record)
            self._write(document.model_copy(update={"records": tuple(rows)}))
            return record

    def get_active(self, engagement_id: str) -> RoERecord | None:
        return next(
            (
                row
                for row in self._read().records
                if row.engagement_id == engagement_id and row.status == "active"
            ),
            None,
        )

    def expire(self, engagement_id: str, roe_id: str, actor_id: str) -> RoERecord | None:
        with self._lock:
            document = self._read()
            rows = list(document.records)
            index = next(
                (
                    i
                    for i, row in enumerate(rows)
                    if row.engagement_id == engagement_id and row.roe_id == roe_id
                ),
                None,
            )
            if index is None:
                return None
            updated = rows[index].model_copy(
                update={"status": "expired", "updated_at": datetime.now(timezone.utc)}
            )
            rows[index] = updated
            self._write(document.model_copy(update={"records": tuple(rows)}))
            return updated

    def check(
        self,
        engagement_id: str,
        tool_id: str,
        arguments: dict[str, Any],
    ) -> RoECheckResult:
        classification = classify_action(tool_id, arguments)
        roe = self.get_active(engagement_id)
        if roe is None:
            # No RoE -> conservative default: read/scan only, no auth/canary.
            reasons: list[str] = []
            if classification.destructive_score > 1:
                reasons.append("no_roe_default_destructive_max=1")
            method = str(arguments.get("method") or "GET").upper()
            if method not in {"GET", "HEAD"}:
                reasons.append("no_roe_default_method_not_allowed")
            return RoECheckResult(
                allowed=not reasons,
                reasons=tuple(reasons),
                destructive_score=classification.destructive_score,
                requires_gate=classification.requires_gate,
                roe_status="none",
            )
        reasons = []
        if roe.status != "active":
            reasons.append(f"roe_status={roe.status}")
        if classification.destructive_score > roe.destructive_max_score:
            reasons.append(
                f"destructive_score={classification.destructive_score}>max={roe.destructive_max_score}"
            )
        method = str(arguments.get("method") or "GET").upper()
        url = str(arguments.get("url") or arguments.get("target") or "").strip()
        proof_url = bool(
            url
            and any(
                _url_host_matches_channel(url, channel)
                for channel in roe.proof_channels
            )
        )
        if proof_url and method in {"POST", "PUT", "GET", "HEAD"}:
            # Operator-declared proof channels accept impact submissions.
            pass
        elif method not in roe.allowed_methods:
            reasons.append(f"method={method} not in {list(roe.allowed_methods)}")
        if url and not url_allowed_by_scope(
            url,
            allowed_roots=roe.scope_roots,
            denied_patterns=roe.denied_patterns,
            proof_channels=roe.proof_channels,
        ):
            reasons.append("url_outside_roe_scope")
        if tool_id in {"test_identity_read", "test_identity_register"} and not roe.allow_authenticated:
            reasons.append("authenticated_testing_not_allowed")
        canary_related = tool_id in {
            "poc_contract_create",
            "poc_contract_verify",
            "http_intruder",
        } or str(arguments.get("canary_id") or "")
        if canary_related and not roe.allow_canary:
            reasons.append("canary_testing_not_allowed")
        if tool_id == "interaction_start" and not roe.allow_oob:
            reasons.append("oob_callbacks_not_allowed")
        return RoECheckResult(
            allowed=not reasons,
            reasons=tuple(reasons),
            destructive_score=classification.destructive_score,
            requires_gate=classification.requires_gate,
            roe_status=roe.status,
        )

    def _read(self) -> Any:
        if not self.path.is_file():
            return _Document(records=())
        try:
            payload = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return _Document(records=())
        try:
            return _Document.model_validate(payload)
        except ValidationError:
            return _Document(records=())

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

    schema_version: str = ROE_SCHEMA_VERSION
    records: tuple[RoERecord, ...] = Field(default_factory=tuple)
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


def _url_host_matches_channel(url: str, channel: str) -> bool:
    from urllib.parse import urlparse

    url_host = (urlparse(url).hostname or "").lower().strip(".")
    channel_text = channel.strip()
    if "://" in channel_text:
        channel_text = urlparse(channel_text).hostname or channel_text
    return bool(url_host) and url_host == channel_text.lower().strip(".")
