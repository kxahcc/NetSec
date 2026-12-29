"""Bounded address-family fallback for standard-library HTTP transports."""

from __future__ import annotations

import http.client
import socket
import time
from typing import Any
from urllib.request import HTTPHandler, HTTPSHandler, Request, build_opener


MAX_ADDRESS_CONNECT_SECONDS = 3.0


def _connection_timeout(timeout: Any) -> float | None:
    if timeout is None or timeout is socket._GLOBAL_DEFAULT_TIMEOUT:
        return None
    value = float(timeout)
    return value if value > 0 else None


def connect_prefer_ipv4(
    address: tuple[str, int],
    timeout: Any = socket._GLOBAL_DEFAULT_TIMEOUT,
    source_address: tuple[str, int] | None = None,
    *_: Any,
) -> socket.socket:
    """Resolve once, prefer IPv4, and bound each address-family attempt."""

    host, port = address
    resolved = socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)
    ordered = sorted(
        resolved,
        key=lambda item: 0 if item[0] == socket.AF_INET else 1,
    )
    total_timeout = _connection_timeout(timeout)
    deadline = (
        time.monotonic() + total_timeout if total_timeout is not None else None
    )
    last_error: OSError | None = None
    for family, socktype, protocol, _canonical_name, sockaddr in ordered:
        remaining = None if deadline is None else deadline - time.monotonic()
        if remaining is not None and remaining <= 0:
            break
        attempt_timeout = MAX_ADDRESS_CONNECT_SECONDS
        if remaining is not None:
            attempt_timeout = min(attempt_timeout, remaining)
        candidate = socket.socket(family, socktype, protocol)
        try:
            candidate.settimeout(attempt_timeout)
            if source_address:
                candidate.bind(source_address)
            candidate.connect(sockaddr)
            candidate.settimeout(total_timeout)
            return candidate
        except OSError as exc:
            last_error = exc
            candidate.close()
    if last_error is not None:
        raise last_error
    raise TimeoutError(f"timed out connecting to {host}:{port}")


class _FallbackHTTPConnection(http.client.HTTPConnection):
    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._create_connection = connect_prefer_ipv4


class _FallbackHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._create_connection = connect_prefer_ipv4


class _FallbackHTTPHandler(HTTPHandler):
    def http_open(self, req: Request) -> Any:
        return self.do_open(_FallbackHTTPConnection, req)


class _FallbackHTTPSHandler(HTTPSHandler):
    def https_open(self, req: Request) -> Any:
        return self.do_open(_FallbackHTTPSConnection, req, context=self._context)


def build_opener_with_address_fallback(*handlers: Any) -> Any:
    return build_opener(
        _FallbackHTTPHandler(),
        _FallbackHTTPSHandler(),
        *handlers,
    )


def urlopen_with_address_fallback(
    request: Request,
    *,
    timeout: Any = socket._GLOBAL_DEFAULT_TIMEOUT,
) -> Any:
    return build_opener_with_address_fallback().open(request, timeout=timeout)


__all__ = [
    "MAX_ADDRESS_CONNECT_SECONDS",
    "build_opener_with_address_fallback",
    "connect_prefer_ipv4",
    "urlopen_with_address_fallback",
]
