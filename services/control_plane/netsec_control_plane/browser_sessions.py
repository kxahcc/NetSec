"""Persistent challenge-aware browser sessions.

Modern Web targets often gate real content behind JavaScript challenges
(River Security/Ruiyin, Cloudflare, Akamai, AWS WAF) or captchas.  Instead of
every channel burning a fresh probe budget, the platform keeps a durable
browser session per target: cookies, solved-challenge state and the challenge
classification.  Once a session has passed a challenge, every channel in the
same correlation group can reuse it.
"""

from __future__ import annotations

import json
import threading
from collections.abc import Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, ValidationError


BROWSER_SESSION_SCHEMA_VERSION = "netsec.browser_sessions/1"

ChallengeKind = Literal["ruiyin", "cloudflare", "akamai", "aws_waf", "generic_js", "captcha", "none"]
SessionSource = Literal["browser_verify", "challenge_solve", "manual", "replay"]
AUTHENTICATED_SESSION_REUSE_SECONDS = 30 * 60


def arguments_request_explicit_anonymous(value: Any) -> bool:
    """Whether tool arguments explicitly disable reusable auth state."""

    if not isinstance(value, Mapping):
        return False
    auth_mode = str(value.get("auth_mode") or "").strip().lower()
    return auth_mode in {"anonymous", "none"}


def authenticated_session_is_fresh(
    value: Any,
    *,
    max_age_seconds: int = AUTHENTICATED_SESSION_REUSE_SECONDS,
    now: datetime | None = None,
) -> bool:
    """Whether a login-established session is recent enough to suppress re-login."""

    if isinstance(value, BrowserSession):
        authenticated = value.authenticated
        timestamp = value.last_verified_at or value.created_at
    elif isinstance(value, dict):
        authenticated = bool(value.get("authenticated"))
        raw_timestamp = value.get("last_verified_at") or value.get("created_at")
        timestamp = None
        if isinstance(raw_timestamp, datetime):
            timestamp = raw_timestamp
        elif str(raw_timestamp or "").strip():
            try:
                timestamp = datetime.fromisoformat(
                    str(raw_timestamp).replace("Z", "+00:00")
                )
            except ValueError:
                timestamp = None
    else:
        return False
    if not authenticated or timestamp is None:
        return False
    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=timezone.utc)
    reference = now or datetime.now(timezone.utc)
    if reference.tzinfo is None:
        reference = reference.replace(tzinfo=timezone.utc)
    return (reference - timestamp).total_seconds() <= max(1, int(max_age_seconds))


class BrowserSession(BaseModel):
    model_config = ConfigDict(extra="forbid")

    session_id: str
    engagement_id: str
    target: str = Field(default="", max_length=2048)
    correlation_group: str = Field(default="", max_length=320)
    cookies: dict[str, str] = Field(default_factory=dict)
    headers: dict[str, str] = Field(default_factory=dict)
    user_agent: str = Field(default="", max_length=512)
    challenge_kind: ChallengeKind = "none"
    challenge_solved: bool = False
    #: True only when a recorded login workflow proved an authenticated target
    #: identity.  Challenge cookies and ordinary pre-login PHPSESSID values are
    #: usable transport state, but they are not authentication evidence.
    authenticated: bool = False
    source: SessionSource = "browser_verify"
    last_verified_at: datetime | None = None
    created_by: str = "agent_worker"
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class BrowserSessionCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="agent_worker", min_length=1, max_length=120)
    target: str = Field(min_length=1, max_length=2048)
    correlation_group: str = Field(default="", max_length=320)
    cookies: dict[str, str] = Field(default_factory=dict)
    headers: dict[str, str] = Field(default_factory=dict)
    user_agent: str = Field(default="", max_length=512)
    authenticated: bool = False
    source: SessionSource = "browser_verify"


class BrowserSessionObserveRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="agent_worker", min_length=1, max_length=120)
    response_status: int | None = None
    response_headers: dict[str, str] = Field(default_factory=dict)
    response_body_preview: str = Field(default="", max_length=200_000)
    cookies: dict[str, str] = Field(default_factory=dict)


class BrowserSessionListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = BROWSER_SESSION_SCHEMA_VERSION
    engagement_id: str
    sessions: tuple[dict[str, Any], ...] = Field(default_factory=tuple)
    count: int = 0


class BrowserSessionMutationResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = BROWSER_SESSION_SCHEMA_VERSION
    engagement_id: str
    session_id: str
    session: dict[str, Any]
    challenge: dict[str, Any] = Field(default_factory=dict)


class BrowserSessionStore:
    """Persisted browser sessions (JSON, thread-safe)."""

    def __init__(self, path: str | Path = "runtime/state/browser-sessions.json") -> None:
        self.path = Path(path)
        self._lock = threading.RLock()

    def create(self, engagement_id: str, request: BrowserSessionCreateRequest) -> BrowserSession:
        now = datetime.now(timezone.utc)
        record = BrowserSession(
            session_id=f"browser_{uuid4().hex[:16]}",
            engagement_id=engagement_id,
            target=request.target.strip(),
            correlation_group=(
                request.correlation_group.strip()
                or _correlation_group_for_target(request.target)
            ),
            cookies=dict(request.cookies or {}),
            headers=dict(request.headers or {}),
            user_agent=request.user_agent.strip(),
            authenticated=request.authenticated,
            source=request.source,
            last_verified_at=now if request.authenticated else None,
            created_by=request.actor_id,
            created_at=now,
            updated_at=now,
        )
        with self._lock:
            document = self._read()
            rows = list(document.sessions)
            rows.append(record)
            self._write(document.model_copy(update={"sessions": tuple(rows)}))
        return record

    def get(self, engagement_id: str, session_id: str) -> BrowserSession | None:
        return next(
            (
                row
                for row in self._read().sessions
                if row.engagement_id == engagement_id and row.session_id == session_id
            ),
            None,
        )

    def list(self, engagement_id: str, *, solved_only: bool = False) -> tuple[BrowserSession, ...]:
        rows = self._read().sessions
        return tuple(
            row
            for row in rows
            if row.engagement_id == engagement_id and (not solved_only or row.challenge_solved)
        )

    def update_from_observation(
        self,
        engagement_id: str,
        session_id: str,
        *,
        cookies: dict[str, str],
        challenge_kind: ChallengeKind,
        challenge_solved: bool,
    ) -> BrowserSession | None:
        with self._lock:
            document = self._read()
            rows = list(document.sessions)
            index = next(
                (
                    i
                    for i, row in enumerate(rows)
                    if row.engagement_id == engagement_id and row.session_id == session_id
                ),
                None,
            )
            if index is None:
                return None
            current = rows[index]
            updated = current.model_copy(
                update={
                    "cookies": {**current.cookies, **cookies},
                    "challenge_kind": challenge_kind,
                    "challenge_solved": challenge_solved or current.challenge_solved,
                    "last_verified_at": datetime.now(timezone.utc),
                    "updated_at": datetime.now(timezone.utc),
                }
            )
            rows[index] = updated
            self._write(document.model_copy(update={"sessions": tuple(rows)}))
            return updated

    def mark_solved(
        self,
        engagement_id: str,
        session_id: str,
        actor_id: str,
    ) -> BrowserSession | None:
        with self._lock:
            document = self._read()
            rows = list(document.sessions)
            index = next(
                (
                    i
                    for i, row in enumerate(rows)
                    if row.engagement_id == engagement_id and row.session_id == session_id
                ),
                None,
            )
            if index is None:
                return None
            updated = rows[index].model_copy(
                update={
                    "challenge_solved": True,
                    "last_verified_at": datetime.now(timezone.utc),
                    "updated_at": datetime.now(timezone.utc),
                    "created_by": actor_id,
                }
            )
            rows[index] = updated
            self._write(document.model_copy(update={"sessions": tuple(rows)}))
            return updated

    def _read(self) -> Any:
        if not self.path.is_file():
            return _Document(sessions=())
        try:
            payload = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return _Document(sessions=())
        try:
            return _Document.model_validate(payload)
        except ValidationError:
            return _Document(sessions=())

    def _write(self, document: Any) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_suffix(f"{self.path.suffix}.tmp")
        temporary.write_text(
            json.dumps(document.model_dump(mode="json"), ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        temporary.replace(self.path)


def detect_challenge(
    *,
    response_status: int | None,
    response_headers: dict[str, str] | None,
    response_body_preview: str,
) -> dict[str, Any]:
    """Classify a WAF/JS challenge from response metadata."""

    headers = response_headers or {}
    header_text = " ".join(f"{key.lower()}:{value}" for key, value in headers.items()).lower()
    body = (response_body_preview or "").lower()
    status = response_status or 0
    kind: ChallengeKind = "none"
    markers: list[str] = []
    if any(marker in header_text for marker in ("ruiyin", "river security", "sec-ms-", "ry-", "ruix")):
        kind = "ruiyin"
        markers.append("ruiyin")
    elif any(marker in header_text for marker in ("cf-chl", "cf-ray", "challenge-platform", "__cf_chl")):
        kind = "cloudflare"
        markers.append("cloudflare")
    elif any(marker in header_text for marker in ("akamai", "_abck", "ak_bmsc", "bm-verify")):
        kind = "akamai"
        markers.append("akamai")
    elif any(marker in header_text for marker in ("awswaf", "aws-waf-token")):
        kind = "aws_waf"
        markers.append("aws_waf")
    elif any(
        marker in body
        for marker in (
            "challenge",
            "captcha",
            "verify you are human",
            "js challenge",
            "enable javascript",
            "cf-chl",
        )
    ):
        kind = "generic_js" if "captcha" not in body else "captcha"
        markers.append("challenge_body")
    if status in {403, 429, 503} and kind == "none":
        kind = "generic_js"
        markers.append(f"http_{status}")
    recommended: str
    if kind in {"ruiyin", "cloudflare", "akamai", "aws_waf", "generic_js"}:
        recommended = "browser_solve"
    elif kind == "captcha":
        recommended = "captcha_human"
    else:
        recommended = "none"
    return {
        "challenge_kind": kind,
        "detected": kind != "none",
        "markers": tuple(markers),
        "recommended_action": recommended,
        "response_status": status,
    }


def _correlation_group_for_target(target: str) -> str:
    text = str(target or "").strip()
    if text.startswith(("http://", "https://")):
        try:
            from urllib.parse import urlparse

            return (urlparse(text).hostname or "").lower()
        except ValueError:
            return ""
    if "/" in text:
        text = text.split("/", 1)[0]
    if ":" in text and text.count(":") == 1:
        text = text.split(":", 1)[0]
    return text.lower()


class _Document(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = BROWSER_SESSION_SCHEMA_VERSION
    sessions: tuple[BrowserSession, ...] = Field(default_factory=tuple)
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
