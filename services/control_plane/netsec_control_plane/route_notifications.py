from __future__ import annotations

import asyncio
import json
import threading
import time
from typing import Any
import anyio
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
    # One shared, one-second outbox snapshot for every open stream: the file is
    # small, but reading it once per tab per second (observed: 15 tabs) is pure
    # duplicated work.  Freshness is unaffected because the streams poll once a
    # second anyway.
    snapshot_lock = threading.Lock()
    snapshot: dict[str, Any] = {"at": 0.0, "rows": ()}

    def _recent_outbox_rows() -> tuple[dict[str, Any], ...]:
        now = time.monotonic()
        with snapshot_lock:
            if now - float(snapshot["at"]) <= 1.0:
                return tuple(snapshot["rows"])
        rows = tuple(
            row for row in active_notification_outbox.list(limit=200) if isinstance(row, dict)
        )
        with snapshot_lock:
            snapshot["at"] = time.monotonic()
            snapshot["rows"] = rows
        return rows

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
        """Push freshly enqueued notifications.

        This used to be a *sync* generator with ``while True: time.sleep(1)``.
        Starlette runs a sync iterator in the AnyIO worker pool, so every open
        console tab pinned one of the 40 worker threads for as long as the tab
        stayed open (a live sample showed 15 notification streams running, i.e.
        15 threads gone before any real work started), and each stream re-read
        the outbox file once per second.

        It is now an async generator: the wait costs no thread, the (blocking)
        outbox read is handed to a worker for the few milliseconds it takes, and
        a one-second shared snapshot means N open tabs read the file once
        instead of N times.
        """

        async def generator():
            # Only freshly enqueued notifications are pushed.  Replaying the
            # whole outbox on every reconnect would re-pop old tool-failure
            # noise each time the page refreshes; consumers (browser
            # notifications / Outbox panel) get new rows only.
            seen: set[str] = set()
            while True:
                now_epoch = time.time()
                for row in await anyio.to_thread.run_sync(_recent_outbox_rows):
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
                await asyncio.sleep(1.0)

        return StreamingResponse(
            generator(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )
