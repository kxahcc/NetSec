"""Small versioning helpers shared by WorkSession Run resolution."""

from __future__ import annotations

from typing import Any


def has_value(value: Any) -> bool:
    return value not in (None, "", (), [])


def versioned_session_value(
    professional: bool,
    field: str,
    requested: Any,
    stored: Any,
) -> Any:
    if (
        professional
        and has_value(requested)
        and has_value(stored)
        and requested != stored
    ):
        raise ValueError(
            f"professional_task {field} is versioned; "
            "update the work session instead"
        )
    return requested if has_value(requested) else stored


__all__ = ["has_value", "versioned_session_value"]
