"""Platform-standard reasoning-effort levels shared by providers and UI."""

from __future__ import annotations


REASONING_EFFORT_LEVELS: tuple[str, ...] = (
    "none",
    "minimal",
    "low",
    "medium",
    "high",
    "xhigh",
    "max",
)


def normalize_reasoning_effort(value: object) -> str:
    """Return a standard reasoning level, or ``""`` for provider default."""

    normalized = str(value or "").strip().lower()
    if not normalized:
        return ""
    if normalized not in REASONING_EFFORT_LEVELS:
        raise ValueError(
            "reasoning_effort must be one of "
            + ", ".join(REASONING_EFFORT_LEVELS)
        )
    return normalized


__all__ = ["REASONING_EFFORT_LEVELS", "normalize_reasoning_effort"]
