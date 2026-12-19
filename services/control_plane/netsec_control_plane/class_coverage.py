"""Canonical class-name compatibility for legacy read models.

Host coverage no longer uses a location-based class floor. The fixed
input-location x vulnerability-class matrix was retired because it created
proof work from syntax rather than observed target behavior. New coverage code
must use semantic mechanism inference, model applicability, and canonical
verdicts. Only the class-name normalizer remains here for older readers.
"""

from __future__ import annotations

from typing import Any

from .class_vocabulary import class_alias


def normalize_class_name(value: Any) -> str:
    """Return the one canonical spelling used by surviving legacy readers."""

    return class_alias(
        str(value or "").strip().lower().replace("-", "_").replace(" ", "_")
    )


__all__ = ["normalize_class_name"]
