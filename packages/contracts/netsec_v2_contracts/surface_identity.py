"""Stable identity rules for observed attack-surface routes."""

from __future__ import annotations

import re
from urllib.parse import urlparse

_PLACEHOLDER_ROUTE_TOKEN_RE = re.compile(
    r"^[A-Z0-9_]*?(?:MARK(?:ER)?|PLACEHOLDER|SENTINEL|REPLACEME)[A-Z0-9_]*$"
)
_NUMBERED_PLACEHOLDER_ROUTE_TOKEN_RE = re.compile(
    r"^(?=.*[0-9])[A-Z0-9_]*?(?:MARK(?:ER)?|PLACEHOLDER|SENTINEL|REPLACEME)[A-Z0-9_]*$",
    re.IGNORECASE,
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
