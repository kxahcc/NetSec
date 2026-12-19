"""Bounded request/response exchange history for HTTP-facing tools.

The Agent Tool Runtime already emits ToolResultEnvelope for every call; this
module projects the HTTP-facing subset (curl/httpx/whatweb/nuclei/ffuf/browser/
proxy...) into a small history the Web cockpit can render, giving users and the
agent a Burp-style audit trail without an interactive proxy/MITM dependency.
"""

from __future__ import annotations

import threading
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from .web_traffic import intelligence_from_request


HTTP_EXCHANGE_TOOL_IDS = frozenset(
    {
        "curl_http_probe",
        "httpx_probe",
        "whatweb_fingerprint",
        "nikto_web_scan",
        "ffuf_content_discovery",
        "gobuster_content_discovery",
        "feroxbuster_content_discovery",
        "nuclei_fingerprint",
        "nuclei_safe_templates",
        "sqlmap_safe_probe",
        "wpscan_fingerprint",
        "browser_verify",
        "proxy_request",
        "burp_active_scan",
        "burp_scan_status",
        "burp_findings",
    }
)


@dataclass(frozen=True)
class HttpExchange:
    exchange_id: str
    engagement_id: str
    task_id: str = ""
    worker_kind: str = ""
    tool_id: str = ""
    target: str = ""
    method: str = ""
    url: str = ""
    status: str = ""
    returncode: int | None = None
    summary: str = ""
    result_preview: str = ""
    artifact_uris: tuple[str, ...] = ()
    intelligence: dict[str, Any] = field(default_factory=dict)
    observed_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def to_dict(self) -> dict[str, Any]:
        return {
            "exchange_id": self.exchange_id,
            "engagement_id": self.engagement_id,
            "task_id": self.task_id,
            "worker_kind": self.worker_kind,
            "tool_id": self.tool_id,
            "target": self.target,
            "method": self.method,
            "url": self.url,
            "status": self.status,
            "returncode": self.returncode,
            "summary": self.summary,
            "result_preview": self.result_preview,
            "artifact_uris": list(self.artifact_uris),
            "intelligence": self.intelligence,
            "observed_at": self.observed_at.isoformat(),
        }


class HttpExchangeStore:
    MAX_PER_ENGAGEMENT = 300

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._rows: dict[str, list[HttpExchange]] = {}

    def record(self, exchange: HttpExchange) -> None:
        with self._lock:
            bucket = self._rows.setdefault(exchange.engagement_id, [])
            bucket.append(exchange)
            if len(bucket) > self.MAX_PER_ENGAGEMENT:
                del bucket[: len(bucket) - self.MAX_PER_ENGAGEMENT]

    def list(self, engagement_id: str, *, limit: int = 50) -> tuple[HttpExchange, ...]:
        with self._lock:
            bucket = list(self._rows.get(engagement_id, ()))
        return tuple(reversed(bucket[-limit:]))


def exchange_from_envelope(
    envelope: Any,
    *,
    engagement_id: str,
    task_id: str,
    worker_kind: str,
) -> HttpExchange | None:
    tool_id = str(getattr(envelope, "tool_id", "") or "")
    if tool_id not in HTTP_EXCHANGE_TOOL_IDS:
        return None
    arguments = getattr(envelope, "request_arguments", None) or {}
    command = tuple(getattr(envelope, "command", ()) or ())
    target = str(
        arguments.get("url")
        or arguments.get("target")
        or arguments.get("host")
        or arguments.get("targets")
        or ""
    )
    url = str(arguments.get("url") or arguments.get("target") or "")
    method = str(arguments.get("method") or (command[0] if command else ""))
    artifact_uris: list[str] = []
    for ref in (getattr(envelope, "artifact_refs", None) or ()):
        if isinstance(ref, dict):
            uri = str(ref.get("artifact_uri") or ref.get("uri") or "")
        else:
            uri = str(
                getattr(ref, "artifact_uri", "")
                or getattr(ref, "uri", "")
                or ""
            )
        if uri:
            artifact_uris.append(uri)
    raw_headers = arguments.get("headers") or {}
    request_headers = (
        {str(key): str(value) for key, value in raw_headers.items()}
        if isinstance(raw_headers, dict)
        else {}
    )
    request_body = str(arguments.get("data") or arguments.get("body") or "")
    intelligence = intelligence_from_request(
        url=url,
        method=method,
        headers=request_headers,
        body=request_body,
        response_status=_int_or_none(getattr(envelope, "response_status", None)),
        response_length=_int_or_none(getattr(envelope, "response_length", None)),
        summary=str(getattr(envelope, "summary", "") or ""),
        failure_category=str(getattr(envelope, "failure_category", "") or ""),
    )
    return HttpExchange(
        exchange_id=f"http_ex_{uuid.uuid4().hex[:16]}",
        engagement_id=engagement_id,
        task_id=task_id,
        worker_kind=worker_kind,
        tool_id=tool_id,
        target=target[:500],
        method=method[:40],
        url=url[:800],
        status=str(getattr(envelope, "status", "") or "")[:80],
        returncode=getattr(envelope, "returncode", None),
        summary=str(getattr(envelope, "summary", "") or "")[:800],
        result_preview=str(getattr(envelope, "result_preview", "") or "")[:1200],
        artifact_uris=tuple(artifact_uris),
        intelligence=intelligence.model_dump(mode="json"),
        observed_at=getattr(envelope, "observed_at", None) or datetime.now(timezone.utc),
    )


def _int_or_none(value: Any) -> int | None:
    try:
        return int(value) if value is not None else None
    except (TypeError, ValueError):
        return None
