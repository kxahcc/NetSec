"""In-process interaction/callback channel for out-of-band vulnerability proof.

Blind SQLi, SSRF, blind XSS, XXE exfiltration and command-injection callbacks
need a collaborator-style endpoint the target can reach.  This module runs a
small local HTTP listener on the control plane, records bounded request facts
per random token, and exposes start/poll primitives that the Agent tool loop
uses.  Records are evidence-grade facts (method/path/source/time), never raw
unbounded payloads.
"""

from __future__ import annotations

import secrets
import threading
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import socketserver
from typing import Any
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field


class InteractionStartRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    purpose: str = Field(default="", max_length=400)
    ttl_seconds: int = Field(default=7200, ge=60, le=86400)
    actor_id: str = Field(default="agent_worker", min_length=1, max_length=120)


class InteractionStartResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    token: str
    callback_url: str
    ldap_callback_url: str = ""
    dns_callback_domain: str = ""
    expires_at: str
    purpose: str = ""


class InteractionPollRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    token: str = Field(min_length=1, max_length=64)
    after: str = Field(default="", max_length=64)
    actor_id: str = Field(default="agent_worker", min_length=1, max_length=120)


class InteractionPollResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    token: str
    found: bool
    expires_at: str = ""
    purpose: str = ""
    records: tuple[dict[str, Any], ...] = Field(default_factory=tuple)


class InteractionStatusResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    enabled: bool
    host: str
    port: int
    ldap_enabled: bool = False
    ldap_port: int = 0
    ldap_error: str = ""
    dns_enabled: bool = False
    dns_domain: str = ""
    dns_port: int = 0
    error: str = ""
    dns_error: str = ""


@dataclass(frozen=True)
class InteractionRecord:
    token: str
    method: str
    path: str
    query: str = ""
    source_ip: str = ""
    user_agent: str = ""
    content_type: str = ""
    body_preview: str = ""
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def to_dict(self) -> dict[str, Any]:
        return {
            "token": self.token,
            "method": self.method,
            "path": self.path,
            "query": self.query,
            "source_ip": self.source_ip,
            "user_agent": self.user_agent,
            "content_type": self.content_type,
            "body_preview": self.body_preview,
            "created_at": self.created_at.isoformat(),
        }


@dataclass
class InteractionToken:
    token: str
    purpose: str = ""
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    expires_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc) + timedelta(hours=2))


class InteractionStore:
    """Bounded in-memory callback record store."""

    MAX_TOKENS = 1000
    MAX_RECORDS_PER_TOKEN = 5000
    MAX_BODY_PREVIEW = 2048

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._tokens: dict[str, InteractionToken] = {}
        self._records: dict[str, list[InteractionRecord]] = {}

    def start(
        self,
        *,
        purpose: str = "",
        ttl_seconds: int = 7200,
        public_base_url: str = "",
    ) -> tuple[str, str, datetime]:
        token = secrets.token_hex(16)
        created = datetime.now(timezone.utc)
        expires = created + timedelta(seconds=max(60, min(ttl_seconds, 86400)))
        with self._lock:
            if len(self._tokens) >= self.MAX_TOKENS:
                self._evict_expired_locked(now=created)
            if len(self._tokens) >= self.MAX_TOKENS:
                oldest = min(self._tokens, key=lambda key: self._tokens[key].created_at)
                self._tokens.pop(oldest, None)
                self._records.pop(oldest, None)
            self._tokens[token] = InteractionToken(
                token=token,
                purpose=purpose[:200],
                created_at=created,
                expires_at=expires,
            )
            self._records.setdefault(token, [])
        base = (public_base_url or "").rstrip("/")
        if not base:
            base = "http://127.0.0.1:19090"
        return token, f"{base}/{token}", expires

    def record(self, token: str, record: InteractionRecord) -> bool:
        with self._lock:
            entry = self._tokens.get(token)
            if entry is None or entry.expires_at < record.created_at:
                return False
            bucket = self._records.setdefault(token, [])
            if len(bucket) >= self.MAX_RECORDS_PER_TOKEN:
                bucket.pop(0)
            bucket.append(record)
            return True

    def match_token_in_text(self, text: str) -> str:
        """Return the active interaction token contained in arbitrary callback
        text (LDAP DN, DNS label, HTTP body).  Empty when none matches."""
        with self._lock:
            self._evict_expired_locked(now=datetime.now(timezone.utc))
            for token in self._tokens:
                if token and token in text:
                    return token
        return ""

    def poll(self, token: str, *, after: datetime | None = None) -> tuple[InteractionToken | None, list[InteractionRecord]]:
        with self._lock:
            entry = self._tokens.get(token)
            if entry is None:
                return None, []
            records = [
                record
                for record in self._records.get(token, ())
                if after is None or record.created_at > after
            ]
            return entry, records

    def _evict_expired_locked(self, *, now: datetime) -> None:
        expired = [token for token, entry in self._tokens.items() if entry.expires_at < now]
        for token in expired:
            self._tokens.pop(token, None)
            self._records.pop(token, None)


def _record_from_request(
    store: InteractionStore,
    handler: BaseHTTPRequestHandler,
    *,
    body: bytes,
) -> bool:
    token = handler.path.lstrip("/").split("/", 1)[0].split("?", 1)[0].lower()
    if not token or not all(character in "0123456789abcdef" for character in token):
        return False
    parsed = urlsplit(handler.path)
    headers = dict(handler.headers.items())
    record = InteractionRecord(
        token=token,
        method=handler.command or "",
        path=parsed.path[:500],
        query=parsed.query[:500],
        source_ip=str(getattr(handler, "client_address", ("",))[0] or ""),
        user_agent=(headers.get("User-Agent") or "")[:300],
        content_type=(headers.get("Content-Type") or "")[:200],
        body_preview=body[: store.MAX_BODY_PREVIEW].decode("utf-8", errors="replace"),
    )
    return store.record(token, record)


class _InteractionRequestHandler(BaseHTTPRequestHandler):
    store: InteractionStore

    def _handle(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(min(length, 8192)) if length > 0 else b""
        _record_from_request(self.store, self, body=body)
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        try:
            self.wfile.write(b'{"status":"ok"}')
        except (BrokenPipeError, ConnectionAbortedError, ConnectionResetError):
            return

    do_GET = _handle
    do_POST = _handle
    do_PUT = _handle
    do_HEAD = _handle
    do_OPTIONS = _handle
    do_DELETE = _handle

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002 - stdlib signature
        # Keep the listener quiet; records are the audit trail.
        return


class InteractionServer:
    def __init__(self, store: InteractionStore, *, host: str, port: int) -> None:
        self.store = store
        self.host = host
        self.port = port
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._start_error: str = ""

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        try:
            handler = type(
                "BoundInteractionHandler",
                (_InteractionRequestHandler,),
                {"store": self.store},
            )
            self._server = ThreadingHTTPServer((self.host, self.port), handler)
            if self.port == 0:
                self.port = int(self._server.server_address[1])
        except OSError as exc:
            # A busy port or missing permission must not take down the control
            # plane; report the failure through /interactions:status instead.
            self._start_error = f"{type(exc).__name__}: {exc}"
            self._server = None
            return
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            name="netsec-interaction-listener",
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None

    def snapshot(self) -> dict[str, Any]:
        return {
            "enabled": bool(self._thread is not None and self._thread.is_alive()),
            "host": self.host,
            "port": self.port,
            "error": self._start_error,
        }


class _LdapInteractionHandler(socketserver.BaseRequestHandler):
    """Minimal LDAP callback handler.

    Records the connection source and any LDAP DN/search string that contains
    one of the store's interaction tokens (proof a JNDI lookup reached us).
    The wire response is a valid LDAP bind success so the lookup does not fail
    the target-side protocol handshake."""

    store: InteractionStore

    def handle(self) -> None:  # noqa: D401 - stdlib interface
        try:
            raw = self.request.recv(65536)
        except OSError:
            return
        if not raw:
            return
        source_ip = str(self.client_address[0])
        created = datetime.now(timezone.utc)
        decoded = _ldap_octet_strings(raw)
        matched_token = self.store.match_token_in_text(" ".join(decoded))
        self.store.record(
            matched_token or "",
            InteractionRecord(
                token=matched_token or "",
                method="LDAP",
                path="/" + (decoded[0] if decoded else ""),
                query="",
                source_ip=source_ip,
                user_agent="ldap-client",
                content_type="application/ldap",
                body_preview=raw[:512].hex(),
                created_at=created,
            ),
        )
        # LDAP bind success (protocolOp 0x61 resultCode success)
        try:
            self.request.sendall(b"0\x0c\x02\x01\x01\x61\x07\x0a\x01\x00\x04\x00\x04\x00")
        except OSError:
            pass


class LdapInteractionServer:
    """TCP listener that accepts LDAP (and plain TCP probe) callbacks.

    This is the generic OOB capability for JNDI/LDAP based RCE validation
    (Log4Shell, Fastjson, WebLogic JNDI, ...): the model asks
    ``interaction_start`` for an ``ldap_callback_url``, embeds it in the JNDI
    payload and ``interaction_poll`` proves the lookup reached our listener."""

    def __init__(self, store: InteractionStore, *, host: str, port: int) -> None:
        self.store = store
        self.host = host
        self.port = port
        self._server: socketserver.ThreadingTCPServer | None = None
        self._thread: threading.Thread | None = None
        self._start_error: str = ""

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        try:
            handler = type(
                "BoundLdapInteractionHandler",
                (_LdapInteractionHandler,),
                {"store": self.store},
            )
            self._server = socketserver.ThreadingTCPServer((self.host, self.port), handler)
            if self.port == 0:
                self.port = int(self._server.server_address[1])
        except OSError as exc:
            self._start_error = f"{type(exc).__name__}: {exc}"
            self._server = None
            return
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            name="netsec-ldap-interaction-listener",
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None

    def snapshot(self) -> dict[str, Any]:
        return {
            "enabled": bool(self._thread is not None and self._thread.is_alive()),
            "host": self.host,
            "port": self.port,
            "error": self._start_error,
        }


def _ldap_octet_strings(raw: bytes, *, max_items: int = 16) -> list[str]:
    """Best-effort extraction of LDAP octet strings (DN/name/baseObject).

    LDAPMessage is a BER sequence; we recursively collect every 0x04 octet
    string value, which carries the DN in bind/search requests."""
    results: list[str] = []

    def walk(data: bytes) -> None:
        if len(results) >= max_items:
            return
        index = 0
        total = len(data)
        while index < total and len(results) < max_items:
            tag = data[index]
            index += 1
            if index >= total:
                return
            length = data[index]
            index += 1
            if length & 0x80:
                count = length & 0x7F
                if count <= 0 or count > 4 or index + count > total:
                    return
                length = int.from_bytes(data[index : index + count], "big")
                index += count
            if index + length > total:
                return
            content = data[index : index + length]
            if tag == 0x04:
                try:
                    results.append(content.decode("utf-8", errors="replace"))
                except Exception:
                    results.append(content.hex())
            elif tag in (0x30, 0x31, 0x60, 0x63, 0x6e):
                walk(content)
            index += length

    walk(raw)
    return results
