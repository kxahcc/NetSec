from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class WorkerRegistration:
    worker_id: str
    host: str = ""
    pid: int | None = None
    roles: tuple[str, ...] = ()
    capabilities: tuple[str, ...] = ()
    heartbeat_at: float = 0.0


class WorkerRegistry:
    """In-memory worker registry with heartbeats and simple load balancing (G54)."""

    def __init__(self, *, heartbeat_ttl_seconds: float = 60.0) -> None:
        self._workers: dict[str, WorkerRegistration] = {}
        self.heartbeat_ttl_seconds = heartbeat_ttl_seconds

    def register(self, registration: WorkerRegistration) -> WorkerRegistration:
        record = WorkerRegistration(
            **{
                **registration.__dict__,
                "heartbeat_at": time.monotonic(),
            }
        )
        self._workers[record.worker_id] = record
        return record

    def heartbeat(self, worker_id: str) -> WorkerRegistration | None:
        current = self._workers.get(worker_id)
        if current is None:
            return None
        record = WorkerRegistration(**{**current.__dict__, "heartbeat_at": time.monotonic()})
        self._workers[worker_id] = record
        return record

    def healthy(self, *, now: float | None = None) -> tuple[WorkerRegistration, ...]:
        moment = now if now is not None else time.monotonic()
        return tuple(
            worker
            for worker in self._workers.values()
            if moment - worker.heartbeat_at <= self.heartbeat_ttl_seconds
        )

    def list(self) -> tuple[WorkerRegistration, ...]:
        return tuple(sorted(self._workers.values(), key=lambda item: item.worker_id))

    def suggested_worker(self, role: str = "") -> WorkerRegistration | None:
        healthy = self.healthy()
        if role:
            healthy = tuple(worker for worker in healthy if not worker.roles or role in worker.roles)
        if not healthy:
            return None
        return min(healthy, key=lambda item: item.heartbeat_at)

    def leader(self, *, now: float | None = None) -> WorkerRegistration | None:
        healthy = self.healthy(now=now)
        return min(healthy, key=lambda item: item.worker_id) if healthy else None
