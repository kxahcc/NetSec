from __future__ import annotations

import hmac
import os
from typing import Any


def auth_required() -> bool:
    env_value = os.environ.get("NETSEC_REQUIRE_AUTH", "").strip().lower()
    return env_value in {"1", "true", "yes"}


def auth_token() -> str:
    return os.environ.get("NETSEC_AUTH_TOKEN", "").strip()


def auth_role() -> str:
    return os.environ.get("NETSEC_AUTH_ROLE", "admin").strip().lower()


def is_loopback_host(host: str) -> bool:
    normalized = str(host or "").lower()
    return normalized in {"127.0.0.1", "::1", "localhost"} or normalized.startswith("127.")


def authenticate(request: Any) -> tuple[bool, str]:
    """Bearer-token authentication for non-loopback deployments (G70)."""

    token = auth_token()
    if not token:
        return False, "no_auth_token_configured"
    authorization = request.headers.get("authorization", "")
    if not authorization.lower().startswith("bearer "):
        return False, "missing_bearer_token"
    presented = authorization.split(" ", 1)[1].strip()
    if not hmac.compare_digest(presented, token):
        return False, "invalid_token"
    return True, auth_role()


def origin_allowed(request: Any) -> bool:
    origin = request.headers.get("origin", "")
    if not origin:
        return True
    host = str(request.url.host or "")
    if is_loopback_host(host):
        return True
    from urllib.parse import urlparse

    parsed = urlparse(origin)
    return bool(parsed.hostname and parsed.hostname == host)
