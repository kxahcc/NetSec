"""Endpoint canonicalisation shared by the Web agent and the control plane.

Coverage accounting ("which discovered endpoints did we actually probe?") is
produced by two different services: the Web Agent decides what it probes while
it runs, and the control plane derives coverage from recorded events.  If the
two disagree about what counts as "the same endpoint", the numbers stop meaning
anything - ``/x`` and ``/x/`` would be two endpoints, and a ``?id=1`` variant
would create a third.  So the rule lives in one place, here.
"""

from __future__ import annotations

from urllib.parse import urlsplit, urlunsplit

__all__ = ["canonical_endpoint", "endpoint_origin"]


def canonical_endpoint(value: str) -> str:
    """Return ``scheme://host/path`` for an absolute URL, else ``""``.

    Lower-cases scheme/host, drops the query and fragment (the same endpoint
    with a different payload is still the same endpoint for coverage), and
    drops a trailing slash.  Non-absolute values return ``""`` so a bare path
    or a shell fragment is never mistaken for a probed endpoint.
    """

    raw = str(value or "").strip().rstrip("\\,")
    if "://" not in raw:
        return ""
    try:
        parts = urlsplit(raw)
    except ValueError:
        return ""
    netloc = parts.netloc.lower()
    if not netloc:
        return ""
    scheme = (parts.scheme or "http").lower()
    path = parts.path or "/"
    if not path.startswith("/"):
        path = "/" + path
    path = path.rstrip("/") or "/"
    return urlunsplit((scheme, netloc, path, "", ""))


def endpoint_origin(value: str) -> str:
    """Return ``scheme://host[:port]`` (lower-cased) for an absolute URL."""

    raw = str(value or "").strip()
    if "://" not in raw:
        return ""
    try:
        parts = urlsplit(raw)
    except ValueError:
        return ""
    if not parts.netloc:
        return ""
    return f"{parts.scheme.lower()}://{parts.netloc.lower()}"
