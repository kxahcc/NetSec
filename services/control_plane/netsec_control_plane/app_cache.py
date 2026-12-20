"""Small per-app read cache used by control-plane projections."""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from typing import Any


class AppScopedViewCache:
    def __init__(self, *, max_age_seconds: float = 15.0) -> None:
        self._max_age_seconds = max(0.0, float(max_age_seconds))
        self._lock = threading.RLock()
        self._values: dict[str, tuple[float, Any]] = {}

    def serve(
        self,
        key: str,
        builder: Callable[[], Any],
    ) -> Any:
        now = time.monotonic()
        with self._lock:
            cached = self._values.get(key)
            if cached is not None and now - cached[0] <= self._max_age_seconds:
                return cached[1]
        value = builder()
        with self._lock:
            self._values[key] = (time.monotonic(), value)
        return value

    def invalidate(self) -> None:
        with self._lock:
            self._values.clear()

