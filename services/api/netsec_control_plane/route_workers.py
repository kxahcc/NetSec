from __future__ import annotations

from typing import Any
from netsec_v2_contracts import (
    ContractViolation,
)
from .worker_registry import WorkerRegistration


from .app_helpers import *  # noqa: F403,F405
from .app_models import *  # noqa: F403,F405


def register_workers_routes(
    app: Any,
    *,
    active_worker_registry: Any,
) -> None:
    @app.post("/workers:register")
    def register_worker(request: dict[str, Any]) -> dict[str, Any]:
        worker_id = str(request.get("worker_id") or "").strip()
        if not worker_id:
            raise ContractViolation("worker_id is required")
        registration = active_worker_registry.register(
            WorkerRegistration(
                worker_id=worker_id,
                host=str(request.get("host") or ""),
                pid=request.get("pid"),
                roles=tuple(str(item) for item in (request.get("roles") or ())),
                capabilities=tuple(str(item) for item in (request.get("capabilities") or ())),
            )
        )
        return {"worker": registration.__dict__}
    @app.post("/workers/{worker_id}:heartbeat")
    def heartbeat_worker(worker_id: str) -> dict[str, Any]:
        record = active_worker_registry.heartbeat(worker_id)
        if record is None:
            raise ContractViolation(f"unknown worker {worker_id}")
        return {"worker": record.__dict__}
    @app.get("/workers")
    def list_workers() -> dict[str, Any]:
        return {
            "workers": [item.__dict__ for item in active_worker_registry.list()],
            "healthy_count": len(active_worker_registry.healthy()),
        }
    @app.get("/workers:leader")
    def worker_leader() -> dict[str, Any]:
        leader = active_worker_registry.leader()
        return {"leader": leader.__dict__ if leader else None}
