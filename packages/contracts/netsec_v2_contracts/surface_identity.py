"""Stable identity rules for observed attack-surface routes."""

from __future__ import annotations

import re
from urllib.parse import unquote, urlparse

_PLACEHOLDER_ROUTE_TOKEN_RE = re.compile(
    r"^[A-Z0-9_]*?(?:MARK(?:ER)?|PLACEHOLDER|SENTINEL|REPLACEME)[A-Z0-9_]*$"
)
_NUMBERED_PLACEHOLDER_ROUTE_TOKEN_RE = re.compile(
    r"^(?=.*[0-9])[A-Z0-9_]*?(?:MARK(?:ER)?|PLACEHOLDER|SENTINEL|REPLACEME)[A-Z0-9_]*$",
    re.IGNORECASE,
)
_SYSTEM_RESOURCE_PREFIXES = (
    "/bin/",
    "/dev/",
    "/etc/",
    "/proc/",
    "/root/",
    "/sbin/",
    "/sys/",
    "/tmp/",
    "/usr/",
    "/var/",
)


def is_placeholder_surface_endpoint(endpoint: str) -> bool:
    """Return true when a path segment is an injected marker, not a route.

    A lowercase marker-shaped word without a digit (for example ``/marker``) is
    left alone: it can be a real application route. Numbered markers are
    case-insensitive because proof payloads commonly append a run-specific id.
    """

    try:
        path = urlparse(str(endpoint or "").strip()).path
    except ValueError:
        return False
    return any(
        bool(
            _PLACEHOLDER_ROUTE_TOKEN_RE.fullmatch(segment.strip("{}"))
            or _NUMBERED_PLACEHOLDER_ROUTE_TOKEN_RE.fullmatch(
                segment.strip("{}")
            )
        )
        for segment in path.split("/")
        if segment
    )


def non_surface_endpoint_reason(endpoint: str) -> str:
    """Return a stable reason when an HTTP path is not a target application route.

    Tool output routinely contains filesystem selectors, reflected one-character
    values and relative links resolved one directory too deep. Treating those as
    live endpoints creates coverage debt that no target request can satisfy.
    """

    text = str(endpoint or "").strip()
    if not text:
        return "empty"
    if any(character.isspace() for character in text):
        return "contains_whitespace"
    try:
        parsed = urlparse(text)
    except ValueError:
        return "invalid_url"
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        return "not_absolute_http"
    path = unquote(parsed.path or "/")
    lowered = path.casefold()
    if lowered.startswith(_SYSTEM_RESOURCE_PREFIXES):
        return "system_resource_path"
    segments = [segment for segment in lowered.split("/") if segment]
    if len(segments) >= 3 and segments[0] in segments[2:]:
        return "repeated_route_root_segment"
    return ""
