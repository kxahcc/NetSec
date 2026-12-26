"""Safe environment inheritance for Runtime V3 subprocess providers."""

from __future__ import annotations

import os
import re


_SENSITIVE_ENVIRONMENT_NAMES = frozenset(
    {
        "authorization",
        "cookie",
        "cookies",
        "credential",
        "credentials",
        "password",
        "passwd",
        "secret",
        "token",
    }
)
_SENSITIVE_ENVIRONMENT_SUFFIXES = (
    "_access_key",
    "_api_key",
    "_credential",
    "_credentials",
    "_password",
    "_passwd",
    "_private_key",
    "_secret",
    "_secret_key",
    "_token",
)


def _is_sensitive_environment_name(name: str) -> bool:
    normalized = re.sub(r"[^a-z0-9]+", "_", str(name).casefold()).strip("_")
    return normalized in _SENSITIVE_ENVIRONMENT_NAMES or normalized.endswith(
        _SENSITIVE_ENVIRONMENT_SUFFIXES
    )


def inherited_process_environment() -> dict[str, str]:
    """Inherit OS process environment without exposing platform credentials."""

    return {
        key: value
        for key, value in os.environ.items()
        if not _is_sensitive_environment_name(key)
    }


__all__ = ["inherited_process_environment"]
