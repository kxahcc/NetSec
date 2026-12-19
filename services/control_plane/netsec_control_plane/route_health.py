from __future__ import annotations

import time
from typing import Any


class RouteHealthRegistry:
    """EWMA latency + failure-score registry for LLM routes (G67).

    Every real provider call records success/failure and latency. Routes with
    repeated failures get exponentially decaying scores and are moved to the
    end of the fallback order, so a slow or broken route is automatically
    deprioritized without a manual config change.
    """

    def __init__(self) -> None:
        self._records: dict[str, dict[str, float]] = {}

    def record_result(self, label: str, *, ok: bool, latency_ms: float = 0.0) -> None:
        record = self._records.setdefault(
            str(label),
            {"failures": 0.0, "latency_ms_ewma": 0.0, "last_result_at": 0.0},
        )
        if ok:
            record["failures"] = 0.0
            previous = float(record["latency_ms_ewma"])
            record["latency_ms_ewma"] = round(0.7 * previous + 0.3 * max(0.0, latency_ms), 1)
        else:
            record["failures"] = float(record["failures"]) + 1.0
        record["last_result_at"] = time.monotonic()

    def score(self, label: str) -> float:
        record = self._records.get(str(label))
        if record is None:
            return 1.0
        return 0.5 ** float(record.get("failures") or 0.0)

    def latency_ms(self, label: str) -> float:
        record = self._records.get(str(label))
        return float(record.get("latency_ms_ewma") or 0.0) if record else 0.0

    def healthy_order(self, routes: list[Any] | tuple[Any, ...]) -> list[Any]:
        ordered = list(routes)
        ordered.sort(
            key=lambda route: (
                -self.score(str(getattr(route, "label", "") or "")),
                self.latency_ms(str(getattr(route, "label", "") or "")),
                str(getattr(route, "label", "") or ""),
            )
        )
        return ordered

    def snapshot(self) -> dict[str, Any]:
        return {
            str(label): {
                "score": self.score(label),
                "latency_ms_ewma": self.latency_ms(label),
                "failures": int(float(record.get("failures") or 0.0)),
                "last_result_at": float(record.get("last_result_at") or 0.0),
            }
            for label, record in sorted(self._records.items())
        }


ROUTE_HEALTH_REGISTRY = RouteHealthRegistry()
