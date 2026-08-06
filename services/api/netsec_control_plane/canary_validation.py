"""Canary-anchored exploit validation.

A canary is a unique, unpredictable value embedded in an authorized target by
the Agent (parameter, header, cookie, file, storage, OOB callback). A finding
is only upgraded to confirmed evidence when the exact canary value appears in
an expected location: response body, error page, stored data or interaction
callback.

Dual-channel confirmation is the platform's anti-false-positive core: a canary
observed through at least two independent channels (or through the OOB
callback channel alone) is marked ``confirmed``; single inline echoes remain
``seen`` and are reported to the Evidence Judge as strong candidates rather
than facts.  This is the NetSec V2 adaptation of canary-based PoC validation
used by production agentic pentest platforms, extended with explicit
multi-channel tracking so the judge never relies on model self-reporting.
"""

from __future__ import annotations

import json
import secrets
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, ValidationError


CANARY_SCHEMA_VERSION = "netsec.canary_validation/1"
CONFIRM_MIN_DISTINCT_CHANNELS = 2

CanaryKind = Literal["parameter", "header", "cookie", "file", "url", "oob", "storage", "other"]
CanaryLocation = Literal["response", "oob", "storage", "error", "log"]
CanaryStatus = Literal["active", "seen", "confirmed", "expired", "revoked"]


class CanaryRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    canary_id: str
    engagement_id: str
    value: str
    kind: CanaryKind = "parameter"
    target: str = Field(default="", max_length=2048)
    channel_id: str = Field(default="", max_length=320)
    purpose: str = Field(default="", max_length=2000)
    expected_locations: tuple[CanaryLocation, ...] = Field(default_factory=lambda: ("response",))
    status: CanaryStatus = "active"
    seen_channels: tuple[CanaryLocation, ...] = Field(default_factory=tuple)
    first_seen_at: datetime | None = None
    first_seen_location: CanaryLocation | None = None
    first_seen_evidence_ref_id: str = Field(default="", max_length=200)
    created_by: str = "agent_worker"
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    expires_at: datetime | None = None

    def observe(
        self,
        *,
        location: CanaryLocation,
        evidence_ref_id: str = "",
    ) -> "CanaryRecord":
        channels = tuple(dict.fromkeys((*self.seen_channels, location)))
        status: CanaryStatus = self.status
        if self.status not in {"expired", "revoked"}:
            if "oob" in channels or len(channels) >= CONFIRM_MIN_DISTINCT_CHANNELS:
                status = "confirmed"
            elif channels:
                status = "seen"
        return self.model_copy(
            update={
                "status": status,
                "seen_channels": channels,
                "first_seen_at": self.first_seen_at or datetime.now(timezone.utc),
                "first_seen_location": self.first_seen_location or location,
                "first_seen_evidence_ref_id": self.first_seen_evidence_ref_id or evidence_ref_id,
            }
        )


class CanaryCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="agent_worker", min_length=1, max_length=120)
    kind: CanaryKind = "parameter"
    target: str = Field(default="", max_length=2048)
    channel_id: str = Field(default="", max_length=320)
    purpose: str = Field(default="", max_length=2000)
    expected_locations: tuple[CanaryLocation, ...] = Field(default_factory=lambda: ("response",))
    ttl_seconds: int = Field(default=24 * 3600, ge=60, le=30 * 24 * 3600)


class CanaryObserveRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="agent_worker", min_length=1, max_length=120)
    canary_id: str = Field(default="", max_length=200)
    location: CanaryLocation = "response"
    evidence_ref_id: str = Field(default="", max_length=200)
    text: str = Field(default="", max_length=200_000)
    reason: str = Field(default="", max_length=1200)


class CanaryListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = CANARY_SCHEMA_VERSION
    engagement_id: str
    canaries: tuple[dict[str, Any], ...] = Field(default_factory=tuple)
    count: int = 0


class CanaryMutationResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = CANARY_SCHEMA_VERSION
    engagement_id: str
    canary_id: str
    status: CanaryStatus
    canary: dict[str, Any]
    matches: tuple[dict[str, Any], ...] = Field(default_factory=tuple)


class CanaryStore:
    """Persisted per-engagement canary registry (JSON file, thread-safe)."""

    def __init__(self, path: str | Path = "runtime/state/canaries.json") -> None:
        self.path = Path(path)
        self._lock = threading.RLock()

    def list(self, engagement_id: str, *, include_expired: bool = False) -> tuple[CanaryRecord, ...]:
        rows = self._read().canaries
        now = datetime.now(timezone.utc)
        visible: list[CanaryRecord] = []
        changed = False
        for row in rows:
            if row.engagement_id != engagement_id:
                continue
            if row.status in {"active", "seen"} and row.expires_at is not None and row.expires_at <= now:
                row = row.model_copy(update={"status": "expired"})
                changed = True
            if include_expired or row.status != "expired":
                visible.append(row)
        if changed:
            self._write_expired_state(rows)
        return tuple(visible)

    def get(self, engagement_id: str, canary_id: str) -> CanaryRecord | None:
        return next(
            (
                row
                for row in self._read().canaries
                if row.engagement_id == engagement_id and row.canary_id == canary_id
            ),
            None,
        )

    def create(self, engagement_id: str, request: CanaryCreateRequest) -> CanaryRecord:
        now = datetime.now(timezone.utc)
        record = CanaryRecord(
            canary_id=f"canary_{uuid4().hex[:16]}",
            engagement_id=engagement_id,
            value=_generate_canary_value(),
            kind=request.kind,
            target=request.target.strip(),
            channel_id=request.channel_id.strip(),
            purpose=request.purpose.strip(),
            expected_locations=tuple(dict.fromkeys(request.expected_locations)),
            created_by=request.actor_id,
            created_at=now,
            expires_at=now + timedelta(seconds=request.ttl_seconds),
        )
        with self._lock:
            document = self._read()
            rows = list(document.canaries)
            rows.append(record)
            self._write(document.model_copy(update={"canaries": tuple(rows)}))
        return record

    def observe(
        self,
        engagement_id: str,
        request: CanaryObserveRequest,
    ) -> tuple[CanaryRecord | None, tuple[dict[str, Any], ...]]:
        """Mark one canary seen, or scan free text against active canaries."""

        matches: list[dict[str, Any]] = []
        with self._lock:
            document = self._read()
            rows = list(document.canaries)
            touched: dict[str, CanaryRecord] = {}
            if request.canary_id.strip():
                target_ids = (request.canary_id.strip(),)
            else:
                target_ids = tuple(
                    row.canary_id
                    for row in rows
                    if row.engagement_id == engagement_id
                    and row.status in {"active", "seen"}
                    and row.value and request.text
                    and row.value in request.text
                )
            for canary_id in target_ids:
                index = next(
                    (
                        i
                        for i, row in enumerate(rows)
                        if row.engagement_id == engagement_id and row.canary_id == canary_id
                    ),
                    None,
                )
                if index is None:
                    continue
                current = rows[index]
                if current.status in {"expired", "revoked"}:
                    continue
                updated = current.observe(
                    location=request.location,
                    evidence_ref_id=request.evidence_ref_id,
                )
                rows[index] = updated
                touched[current.canary_id] = updated
                matches.append(
                    {
                        "canary_id": updated.canary_id,
                        "value": updated.value,
                        "location": request.location,
                        "status": updated.status,
                        "seen_channels": list(updated.seen_channels),
                    }
                )
            if touched:
                self._write(document.model_copy(update={"canaries": tuple(rows)}))
        primary = next(
            (touched[key] for key in touched if key == request.canary_id.strip()),
            next(iter(touched.values()), None),
        )
        return primary, tuple(matches)

    def expire(self, engagement_id: str, canary_id: str, actor_id: str) -> CanaryRecord | None:
        with self._lock:
            document = self._read()
            rows = list(document.canaries)
            index = next(
                (
                    i
                    for i, row in enumerate(rows)
                    if row.engagement_id == engagement_id and row.canary_id == canary_id
                ),
                None,
            )
            if index is None:
                return None
            updated = rows[index].model_copy(
                update={"status": "expired", "created_by": actor_id}
            )
            rows[index] = updated
            self._write(document.model_copy(update={"canaries": tuple(rows)}))
            return updated

    def _read(self) -> Any:
        if not self.path.is_file():
            return _Document(canaries=())
        try:
            payload = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return _Document(canaries=())
        try:
            return _Document.model_validate(payload)
        except ValidationError:
            return _Document(canaries=())

    def _write(self, document: Any) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_suffix(f"{self.path.suffix}.tmp")
        temporary.write_text(
            json.dumps(document.model_dump(mode="json"), ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        for attempt in (1, 2, 3):
            try:
                temporary.replace(self.path)
                return
            except PermissionError:
                if attempt == 3:
                    raise
                time.sleep(0.05)

    def _write_expired_state(self, rows: list[CanaryRecord]) -> None:
        document = self._read()
        self._write(document.model_copy(update={"canaries": tuple(rows)}))


def canary_summary_payload(canaries: tuple[CanaryRecord, ...], *, limit: int = 8) -> dict[str, Any]:
    """Compact model/UI-facing summary of active canaries."""

    active = tuple(c for c in canaries if c.status in {"active", "seen"})[:limit]
    return {
        "count": len(canaries),
        "active_count": sum(1 for c in canaries if c.status in {"active", "seen"}),
        "confirmed_count": sum(1 for c in canaries if c.status == "confirmed"),
        "canaries": [
            {
                "canary_id": record.canary_id,
                "kind": record.kind,
                "target": record.target,
                "channel_id": record.channel_id,
                "purpose": record.purpose,
                "status": record.status,
                "seen_channels": list(record.seen_channels),
                "expected_locations": list(record.expected_locations),
                "expires_at": record.expires_at.isoformat() if record.expires_at else "",
            }
            for record in active
        ],
    }


def _generate_canary_value() -> str:
    return f"nc-{uuid4().hex[:16]}-{secrets.token_hex(6)}"


class _Document(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = CANARY_SCHEMA_VERSION
    canaries: tuple[CanaryRecord, ...] = Field(default_factory=tuple)
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
