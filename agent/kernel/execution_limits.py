from __future__ import annotations

import time
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Iterator

from agent.kernel.errors import ToolTimeoutError


_DEADLINE: ContextVar[float | None] = ContextVar(
    "runtime_v3_capability_deadline",
    default=None,
)


@contextmanager
def operation_deadline(timeout_seconds: float) -> Iterator[float]:
    """Bound one capability invocation, including its provider fallbacks."""

    seconds = max(0.001, float(timeout_seconds))
    deadline = time.monotonic() + seconds
    parent = _DEADLINE.get()
    if parent is not None:
        deadline = min(deadline, parent)
    token = _DEADLINE.set(deadline)
    try:
        yield deadline
    finally:
        _DEADLINE.reset(token)


def remaining_timeout_seconds(default: float | None = None) -> float:
    """Return the shorter of the provider default and the platform deadline."""

    fallback = max(0.001, float(default)) if default is not None else None
    deadline = _DEADLINE.get()
    if deadline is None:
        return fallback if fallback is not None else 120.0
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise ToolTimeoutError("capability execution deadline exceeded")
    if fallback is None:
        return remaining
    return min(fallback, remaining)


def deadline_expired() -> bool:
    deadline = _DEADLINE.get()
    return deadline is not None and deadline <= time.monotonic()


def raise_if_deadline_expired() -> None:
    """Cooperative checkpoint for bounded synchronous provider loops."""

    if deadline_expired():
        raise ToolTimeoutError("capability execution deadline exceeded")
