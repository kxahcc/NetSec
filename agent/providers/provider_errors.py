"""Structured classification for model-provider transport failures."""

from __future__ import annotations

import http.client
import json
import socket
import urllib.error
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any

from agent.kernel.errors import ModelProtocolError, ProviderUnavailableError


_RETRYABLE_STATUSES = frozenset({408, 425, 429})
_AUTHENTICATION_STATUSES = frozenset({401, 403})
_BILLING_STATUSES = frozenset({402})


def _status_code(exc: BaseException) -> int | None:
    for attribute in ("status_code", "code"):
        raw = getattr(exc, attribute, None)
        if isinstance(raw, int) and not isinstance(raw, bool):
            return raw
    return None


def _headers(exc: BaseException) -> Any:
    for candidate in (
        getattr(exc, "headers", None),
        getattr(getattr(exc, "response", None), "headers", None),
    ):
        if candidate is not None:
            return candidate
    return None


def retry_after_seconds(exc: BaseException) -> float | None:
    headers = _headers(exc)
    if headers is None:
        return None
    raw: Any = None
    try:
        raw = headers.get("Retry-After")
        if raw is None:
            raw = headers.get("retry-after")
    except Exception:  # noqa: BLE001 - provider error objects vary
        return None
    if raw is None:
        return None
    text = str(raw).strip()
    if not text:
        return None
    try:
        return max(0.0, float(text))
    except ValueError:
        pass
    try:
        parsed = parsedate_to_datetime(text)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return max(
            0.0,
            (parsed.astimezone(timezone.utc) - datetime.now(timezone.utc)).total_seconds(),
        )
    except (TypeError, ValueError, OverflowError):
        return None


def classify_provider_exception(
    exc: BaseException,
    *,
    provider_identity: str = "",
    model_identity: str = "",
) -> ProviderUnavailableError:
    if isinstance(exc, ProviderUnavailableError):
        return exc
    status = _status_code(exc)
    retryable = isinstance(
        exc,
        (
            urllib.error.URLError,
            TimeoutError,
            socket.timeout,
            ConnectionError,
            OSError,
        ),
    )
    if status in _AUTHENTICATION_STATUSES:
        kind = "authentication"
        retryable = False
    elif status in _BILLING_STATUSES:
        kind = "billing"
        retryable = False
    elif status == 429:
        kind = "rate_limit"
        retryable = True
    elif status in _RETRYABLE_STATUSES or (status is not None and status >= 500):
        kind = "server"
        retryable = True
    elif status is not None:
        kind = "client_error"
        retryable = False
    elif isinstance(exc, (TimeoutError, socket.timeout)):
        kind = "timeout"
        retryable = True
    elif isinstance(
        exc,
        (
            json.JSONDecodeError,
            UnicodeDecodeError,
            ModelProtocolError,
        ),
    ):
        kind = "invalid_response"
        retryable = True
    elif isinstance(exc, http.client.HTTPException):
        kind = "transport"
        retryable = True
    elif isinstance(exc, (ConnectionError, OSError, urllib.error.URLError)):
        kind = "transport"
        retryable = True
    else:
        kind = "provider"
        retryable = False
    retry_after = retry_after_seconds(exc) if retryable else None
    provider = str(provider_identity or "unknown")
    parts = [f"provider {provider} {kind}"]
    if status is not None:
        parts.append(f"HTTP {status}")
    if retry_after is not None:
        parts.append(f"retry-after {retry_after:g}s")
    return ProviderUnavailableError(
        "; ".join(parts),
        retryable=retryable,
        status_code=status,
        retry_after_seconds=retry_after,
        failure_kind=kind,
        provider_identity=provider_identity,
        model_identity=model_identity,
    )


def is_provider_failure_exception(exc: BaseException) -> bool:
    """Return whether an exception came from the provider/transport boundary."""

    if isinstance(exc, ProviderUnavailableError):
        return True
    if _status_code(exc) is not None:
        return True
    return isinstance(
        exc,
        (
            urllib.error.URLError,
            TimeoutError,
            socket.timeout,
            ConnectionError,
            OSError,
        ),
    )


__all__ = [
    "classify_provider_exception",
    "is_provider_failure_exception",
    "retry_after_seconds",
]
