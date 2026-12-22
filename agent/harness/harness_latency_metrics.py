"""Pure tool-latency projection from canonical Run events."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from math import ceil
from typing import Any

from netsec_runtime_v3_contracts import (
    HarnessToolLatencyMetrics,
    RunEvent,
    RunEventType,
)


def _timestamp(value: object) -> datetime | None:
    raw = str(value or "").strip()
    if not raw:
        return None
    try:
        parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=timezone.utc)


def _invocation(payload: Mapping[str, Any]) -> Mapping[str, Any]:
    raw = payload.get("invocation")
    return raw if isinstance(raw, Mapping) else {}


def _event_key(event: RunEvent) -> str:
    payload = event.payload
    invocation = _invocation(payload)
    return str(
        payload.get("action_id")
        or payload.get("call_id")
        or invocation.get("invocation_id")
        or ""
    )


def _started_at(event: RunEvent) -> datetime | None:
    invocation = _invocation(event.payload)
    return _timestamp(invocation.get("started_at"))


def _completed_at(event: RunEvent) -> datetime | None:
    invocation = _invocation(event.payload)
    return _timestamp(invocation.get("completed_at"))


def _percentile(values: Sequence[float], percentile: int) -> float:
    index = max(0, ceil(len(values) * percentile / 100) - 1)
    return round(values[min(index, len(values) - 1)], 3)


class ToolLatencyState:
    """Pair tool events and report measured latency without zero-filling gaps."""

    def __init__(self) -> None:
        self._starts: dict[str, tuple[datetime | None, str]] = {}
        self.durations: list[float] = []
        self.failed = 0
        self.missing = 0
        self.slowest_capability_id = ""
        self.slowest_ms = -1.0

    def observe_event(self, event: RunEvent) -> None:
        if event.event_type is RunEventType.TOOL_STARTED:
            key = _event_key(event)
            if not key:
                self.missing += 1
                return
            if key in self._starts:
                self.missing += 1
                return
            capability_id = str(event.payload.get("capability_id") or "")
            self._starts[key] = (_started_at(event), capability_id)
            return
        if event.event_type not in {
            RunEventType.TOOL_COMPLETED,
            RunEventType.TOOL_FAILED,
        }:
            return
        key = _event_key(event)
        if not key:
            self.missing += 1
            return
        started = self._starts.pop(key, None)
        if started is None:
            self.missing += 1
            return
        started_at, capability_id = started
        capability_id = str(event.payload.get("capability_id") or capability_id)
        completed_at = _completed_at(event)
        if started_at is None or completed_at is None:
            self.missing += 1
            return
        duration_ms = (completed_at - started_at).total_seconds() * 1000.0
        if duration_ms < 0:
            self.missing += 1
            return
        duration_ms = round(duration_ms, 3)
        self.durations.append(duration_ms)
        if event.event_type is RunEventType.TOOL_FAILED:
            self.failed += 1
        if duration_ms > self.slowest_ms:
            self.slowest_ms = duration_ms
            self.slowest_capability_id = capability_id

    def metrics(self) -> HarnessToolLatencyMetrics:
        ordered = sorted(self.durations)
        if not ordered:
            return HarnessToolLatencyMetrics(
                in_flight_samples=len(self._starts),
                failed_samples=self.failed,
                missing_samples=self.missing,
            )
        total = round(sum(ordered), 3)
        return HarnessToolLatencyMetrics(
            samples=len(ordered),
            failed_samples=self.failed,
            in_flight_samples=len(self._starts),
            missing_samples=self.missing,
            min_ms=ordered[0],
            mean_ms=round(total / len(ordered), 3),
            p50_ms=_percentile(ordered, 50),
            p95_ms=_percentile(ordered, 95),
            max_ms=ordered[-1],
            total_ms=total,
            slowest_capability_id=self.slowest_capability_id,
        )


__all__ = ["ToolLatencyState"]
