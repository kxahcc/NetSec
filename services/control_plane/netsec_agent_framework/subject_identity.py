"""Stable identities for model-authored request subjects.

Claims describe the same input in inconsistent prose (``security``,
``security (cookie)``, or ``security (cookie) with id (query)``).  Those are
not different vulnerabilities.  This module owns the small, target-neutral
normalization shared by proof deduplication, the canonical ledger and coverage.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import Any


_RELATION_SPLIT = re.compile(
    r"\s+(?:with|via|using|from|through|alongside)\s+",
    re.IGNORECASE,
)
_PARENTHETICAL = re.compile(r"\([^)]*\)")
_TOKEN_SPLIT = re.compile(r"[^a-z0-9_.:-]+")
_IGNORED_TOKENS = frozenset(
    {
        "and",
    }
)


def subject_tokens(value: Any, *, ignored: Iterable[str] = ()) -> tuple[str, ...]:
    """Return the primary request-subject tokens from free-form parameter text."""

    text = str(value or "").strip().casefold()
    if not text:
        return ()
    # Text after a relation word commonly identifies where the subject was
    # observed or a sibling value used to prove it, not a second finding.
    text = _RELATION_SPLIT.split(text, maxsplit=1)[0]
    text = _PARENTHETICAL.sub(" ", text)
    ignored_tokens = _IGNORED_TOKENS.union(
        str(item).strip().casefold() for item in ignored if str(item).strip()
    )
    return tuple(
        sorted(
            {
                token
                for token in _TOKEN_SPLIT.split(text)
                if token and token not in ignored_tokens
            }
        )
    )


def subject_key(value: Any, *, ignored: Iterable[str] = ()) -> str:
    """Canonical comma-joined identity for a request subject."""

    return ",".join(subject_tokens(value, ignored=ignored))


__all__ = ["subject_key", "subject_tokens"]
