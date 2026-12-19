"""How the run was started decides how much mapping it owes (C44).

Two shapes are legitimate and they are not the same job:

* **a root domain or an organisation range** -- the surface is unknown, so the mapping layer
  works the full job: enumerate, profile, rate, rank, then dispose of what it selected;
* **one URL, one interface, one ``ip:port``** -- the operator already named the unit, so the
  mapping layer owes only a **minimal profile** (fingerprint, technology, auth wall, open
  ports) and the run goes straight to disposal.

The old shape was "mapping first, always": a single interface input still walked the full
enumeration ladder, and a run that skipped it was treated as incomplete.  This module
classifies the entry from what the scope actually contains and names what the minimal
profile still has to show -- the reading that says "we went straight to disposal" without
also saying "we skipped the profile".
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

ENTRY_ROOT_DOMAIN = "root_domain"
ENTRY_URL = "url"
ENTRY_IP_PORT = "ip_port"
ENTRY_MIXED = "mixed"
ENTRY_UNKNOWN = "unknown"

DEPTH_FULL = "full"
DEPTH_MINIMAL = "minimal"

#: What a minimal profile has to show before the run may dispose.  Each entry is
#: (name, predicate over the profile) -- the platform names what is missing instead of
#: treating an empty profile as "nothing to say".
MINIMAL_PROFILE_FACTS: tuple[str, ...] = (
    "fingerprint",
    "technology",
    "auth_wall",
    "open_ports",
)


def classify_entry_shape(roots: Iterable[Any]) -> str:
    """The entry shape of a scope: one input's shape, ``mixed`` when several disagree."""

    shapes: set[str] = set()
    for raw in roots or ():
        text = str(raw or "").strip().lower()
        if not text:
            continue
        if text.startswith(("http://", "https://")):
            shapes.add(ENTRY_URL)
            continue
        if ":" in text and text.rsplit(":", 1)[-1].isdigit():
            shapes.add(ENTRY_IP_PORT)
            continue
        if "/" in text:  # a CIDR or a range
            shapes.add(ENTRY_IP_PORT)
            continue
        shapes.add(ENTRY_ROOT_DOMAIN)
    if not shapes:
        return ENTRY_UNKNOWN
    if len(shapes) > 1:
        return ENTRY_MIXED
    return next(iter(shapes))


def mapping_depth_for(entry_shape: str) -> str:
    """Full mapping for an unknown surface; a minimal profile for a named unit."""

    shape = str(entry_shape or "").strip().lower()
    if shape in {ENTRY_URL, ENTRY_IP_PORT}:
        return DEPTH_MINIMAL
    return DEPTH_FULL


def minimal_profile_gaps(profile: Mapping[str, Any] | None) -> tuple[str, ...]:
    """Which minimal-profile facts a named unit still has to show."""

    if not isinstance(profile, Mapping):
        return MINIMAL_PROFILE_FACTS

    def _present(name: str) -> bool:
        value = profile.get(name)
        if isinstance(value, (list, tuple, set, dict)):
            return bool(value)
        return bool(str(value or "").strip())

    return tuple(fact for fact in MINIMAL_PROFILE_FACTS if not _present(fact))


def summarize_entry_shape(
    roots: Iterable[Any],
    *,
    profile: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """The entry reading: shape, depth, and what a minimal profile still owes."""

    shape = classify_entry_shape(roots)
    depth = mapping_depth_for(shape)
    gaps = minimal_profile_gaps(profile) if depth == DEPTH_MINIMAL else ()
    return {
        "entry_shape": shape,
        "mapping_depth": depth,
        "minimal_profile_required": list(MINIMAL_PROFILE_FACTS) if depth == DEPTH_MINIMAL else [],
        "minimal_profile_missing": list(gaps),
        "disposal_allowed": depth == DEPTH_FULL or not gaps,
        "entry_shape_readable": (
            f"shape={shape} depth={depth}"
            + (f" missing={','.join(gaps)}" if gaps else "")
        ),
    }
