from __future__ import annotations

from typing import Any

from .app_helpers import *  # noqa: F403,F405
from .app_models import *  # noqa: F403,F405
from .hooks import HookRule


def register_hooks_routes(
    app: Any,
    *,
    _require_admin: Any,
    active_hook_registry: Any,
) -> None:
    @app.get("/hooks")
    def list_hooks() -> dict[str, Any]:
        return {"hooks": [rule.__dict__ for rule in active_hook_registry.list()]}
    @app.put("/hooks/{hook_id}")
    def upsert_hook(hook_id: str, request: dict[str, Any]) -> dict[str, Any]:
        _require_admin()
        rule = HookRule(
            hook_id=hook_id,
            event_patterns=tuple(str(item) for item in request.get("event_patterns") or ("agent_runtime.",)),
            actions=tuple(str(item) for item in request.get("actions") or ("notify",)),
            script=str(request.get("script") or ""),
            enabled=bool(request.get("enabled", True)),
        )
        return {"hook": active_hook_registry.upsert(rule).__dict__}
    @app.delete("/hooks/{hook_id}")
    def delete_hook(hook_id: str) -> dict[str, Any]:
        _require_admin()
        return {"deleted": active_hook_registry.delete(hook_id)}
