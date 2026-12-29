"""Delete routes for audit-preserving project and WorkSession retirement."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from fastapi import HTTPException, Request


def register_runtime_v3_collection_lifecycle_routes(
    router: Any,
    *,
    service: Any,
    require_project: Callable[[Request, str], None],
    require_session: Callable[[Request, str], Any],
    actor_resolver: Callable[[Request], str],
) -> None:
    @router.delete("/projects/{project_id}")
    def delete_project(project_id: str, http_request: Request) -> dict[str, Any]:
        require_project(http_request, project_id)
        try:
            service.delete_project(
                project_id,
                actor_id=actor_resolver(http_request),
                reason="deleted by operator",
            )
        except KeyError:
            raise HTTPException(status_code=404, detail="project not found") from None
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from None
        return {
            "schema_version": "netsec.runtime_v3_project_delete/1",
            "project_id": project_id,
            "deleted": True,
        }

    @router.delete("/work-sessions/{work_session_id}")
    def delete_work_session(
        work_session_id: str,
        http_request: Request,
    ) -> dict[str, Any]:
        require_session(http_request, work_session_id)
        try:
            service.delete_work_session(
                work_session_id,
                actor_id=actor_resolver(http_request),
                reason="deleted by operator",
            )
        except KeyError:
            raise HTTPException(status_code=404, detail="work session not found") from None
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from None
        return {
            "schema_version": "netsec.runtime_v3_work_session_delete/1",
            "work_session_id": work_session_id,
            "deleted": True,
        }


__all__ = ["register_runtime_v3_collection_lifecycle_routes"]
