from __future__ import annotations

from .project_memory import (
    ProjectMemoryDocument,
    ProjectMemoryUpdateRequest,
)

from typing import Any
# NOTE: no names from the wildcard imports are used by this module.



def register_project_memory_routes(
    app: Any,
    *,
    active_project_memory_store: Any,
) -> None:
    @app.get("/project-memory", response_model=ProjectMemoryDocument)
    def get_project_memory() -> ProjectMemoryDocument:
        return active_project_memory_store.response()
    @app.put("/project-memory", response_model=ProjectMemoryDocument)
    def update_project_memory(request: ProjectMemoryUpdateRequest) -> ProjectMemoryDocument:
        return active_project_memory_store.save(request)
