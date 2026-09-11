from __future__ import annotations

import json
import time
from typing import Any
from fastapi import Query
from fastapi.responses import StreamingResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from .notifications import (
    NotificationRule,
)
# NOTE: no names from the wildcard imports are used by this module.




def register_notifications_routes(
    app: Any,
    *,
    _require_admin: Any,
    active_notification_outbox: Any,
    active_notification_registry: Any,
) -> None:
    @app.get("/notifications/rules")
    def list_notification_rules() -> dict[str, Any]:
        return {"rules": [rule.__dict__ for rule in active_notification_registry.list()]}
    @app.put("/notifications/rules/{rule_id}")
    def upsert_notification_rule(rule_id: str, request: dict[str, Any]) -> dict[str, Any]:
        _require_admin()
        rule = NotificationRule(
            rule_id=rule_id,
            event_types=tuple(str(item) for item in (request.get("event_types") or ())),
            channel=str(request.get("channel") or "desktop"),
            webhook_url=str(request.get("webhook_url") or ""),
            enabled=bool(request.get("enabled", True)),
            dedupe_window_seconds=int(request.get("dedupe_window_seconds") or 300),
            rate_limit_per_hour=int(request.get("rate_limit_per_hour") or 10),
        )
        return {"rule": active_notification_registry.upsert(rule).__dict__}
    @app.put("/notifications/rules")
    def upsert_notification_rule_without_id() -> dict[str, Any]:
        # Missing id -> the Web client calls PUT /notifications/rules/ (no path id).
        raise StarletteHTTPException(
            status_code=400,
            detail="rule_id is required: fill the Rule ID field (PUT /notifications/rules/{rule_id})",
        )
    @app.delete("/notifications/rules/{rule_id}")
    def delete_notification_rule(rule_id: str) -> dict[str, Any]:
        _require_admin()
        return {"deleted": active_notification_registry.delete(rule_id)}
    @app.get("/notifications/outbox")
    def list_notification_outbox(limit: int = Query(default=100, ge=1, le=500)) -> dict[str, Any]:
        return {"notifications": list(active_notification_outbox.list(limit=limit))}
    @app.get("/notifications/stream")
    def stream_notifications() -> StreamingResponse:
        def generator():
            # Only freshly enqueued notifications are pushed.  Replaying the
            # whole outbox on every reconnect would re-pop old tool-failure
            # noise each time the page refreshes; consumers (browser
            # notifications / Outbox panel) get new rows only.
            seen: set[str] = set()
            while True:
                now_epoch = time.time()
                for row in active_notification_outbox.list(limit=200):
                    try:
                        enqueued = float(row.get("enqueued_at_epoch") or 0)
                    except (TypeError, ValueError):
                        enqueued = 0.0
                    if now_epoch - enqueued > 60.0:
                        continue
                    key = (
                        f"{row.get('enqueued_at_monotonic')}:{row.get('event_id') or ''}:"
                        f"{row.get('rule_id') or ''}"
                    )
                    if key in seen:
                        continue
                    seen.add(key)
                    yield f"data: {json.dumps(row, ensure_ascii=False)}\n\n"
                time.sleep(1.0)

        return StreamingResponse(
            generator(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )
