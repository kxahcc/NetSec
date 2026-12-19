"""Small numeric helpers shared by pure harness metric projections."""

from __future__ import annotations


def non_negative_int(value: object) -> int:
    if value is None or isinstance(value, bool):
        return 0
    try:
        return max(0, int(value))
    except (TypeError, ValueError, OverflowError):
        return 0


def non_negative_float(value: object) -> float:
    if value is None or isinstance(value, bool):
        return 0.0
    try:
        return max(0.0, float(value))
    except (TypeError, ValueError, OverflowError):
        return 0.0
