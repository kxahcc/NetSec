"""Engagement project scope normalization for Runtime V3."""

from __future__ import annotations

import ipaddress
from collections.abc import Sequence


def expand_engagement_scope_roots(roots: Sequence[str]) -> tuple[str, ...]:
    """Expand a project root domain to exact apex plus subdomain wildcard.

    Full URLs, CIDRs, explicit wildcards and host:port entries remain exact.
    Bare IP addresses also remain exact and are not turned into wildcards.
    """

    expanded: list[str] = []
    for raw in roots:
        value = str(raw or "").strip()
        if not value:
            continue
        normalized = value.rstrip(".").casefold()
        is_bare_host = (
            "://" not in normalized
            and "/" not in normalized
            and ":" not in normalized
            and not normalized.startswith("*.")
        )
        if is_bare_host:
            try:
                ipaddress.ip_address(normalized)
            except ValueError:
                expanded.extend((normalized, f"*.{normalized}"))
                continue
        expanded.append(value)
    return tuple(dict.fromkeys(expanded))
