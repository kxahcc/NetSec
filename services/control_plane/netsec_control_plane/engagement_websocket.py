from __future__ import annotations

import asyncio
import time
from typing import Any, Callable

from fastapi import Query, WebSocket, WebSocketDisconnect

from .app_helpers import _select_events_after_cursor


def register_engagement_event_websocket(
    app: Any,
    runtime_getter: Callable[[], Any],
) -> None:
    @app.websocket("/engagements/{engagement_id}/events:ws")
    async def websocket_events(
        websocket: WebSocket,
        engagement_id: str,
        after_event_id: str | None = None,
        max_events: int = Query(default=1000, ge=1, le=5000),
        idle_timeout_seconds: float = Query(default=120.0, ge=0.0, le=300.0),
        poll_interval_seconds: float = Query(default=3.0, ge=2.0, le=15.0),
    ) -> None:
        runtime = runtime_getter()
        await websocket.accept()
        if runtime.active_settings.auth_enabled:
            token = websocket.query_params.get("access_token") or ""
            try:
                current = runtime.active_auth_backend.resolve_bearer(
                    f"Bearer {token}"
                )
            except Exception:
                await websocket.send_json(
                    {
                        "type": "stream_error",
                        "engagement_id": engagement_id,
                        "error": "authentication required",
                    }
                )
                await websocket.close(code=4401)
                return
            if str(getattr(current, "role", "") or "") != "admin":
                try:
                    record = runtime.active_store.get_engagement(engagement_id)
                    allowed = record.owner_user_id == str(
                        getattr(current, "user_id", "") or ""
                    )
                except Exception:
                    allowed = False
                if not allowed:
                    await websocket.send_json(
                        {
                            "type": "stream_error",
                            "engagement_id": engagement_id,
                            "error": "engagement not found",
                        }
                    )
                    await websocket.close(code=4403)
                    return
        try:
            runtime.active_store.get_engagement(engagement_id)
        except Exception as exc:  # noqa: BLE001 - clients need structured close feedback.
            await websocket.send_json(
                {
                    "type": "stream_error",
                    "engagement_id": engagement_id,
                    "error": str(exc),
                }
            )
            await websocket.close(code=4404)
            return

        cursor = after_event_id
        sent_count = 0
        idle_deadline = time.monotonic() + idle_timeout_seconds
        cursor_reset_reported = False
        await websocket.send_json(
            {
                "type": "stream_opened",
                "engagement_id": engagement_id,
                "cursor": cursor,
                "transport": "websocket",
            }
        )
        try:
            while sent_count < max_events:
                all_events = runtime.active_store.list_events(engagement_id)
                selected_events, cursor_found, has_more, truncated = (
                    _select_events_after_cursor(
                        all_events,
                        after_event_id=cursor,
                        limit=max_events - sent_count,
                    )
                )
                if cursor and not cursor_found and not cursor_reset_reported:
                    cursor_reset_reported = True
                    await websocket.send_json(
                        {
                            "type": "cursor_reset",
                            "engagement_id": engagement_id,
                            "requested_cursor": cursor,
                            "recovered_event_count": len(selected_events),
                            "total_event_count": len(all_events),
                            "truncated": truncated,
                        }
                    )
                if selected_events:
                    for event in selected_events:
                        cursor = event.event_id
                        sent_count += 1
                        await websocket.send_json(
                            {
                                "type": "agent_event",
                                "engagement_id": engagement_id,
                                "cursor": cursor,
                                "event": event.model_dump(mode="json"),
                                "sent_count": sent_count,
                                "has_more": has_more,
                            }
                        )
                    idle_deadline = time.monotonic() + idle_timeout_seconds
                    if sent_count >= max_events:
                        break
                    continue
                if idle_timeout_seconds <= 0 or time.monotonic() >= idle_deadline:
                    break
                await websocket.send_json(
                    {
                        "type": "heartbeat",
                        "engagement_id": engagement_id,
                        "cursor": cursor,
                        "total_event_count": len(all_events),
                        "sent_count": sent_count,
                    }
                )
                await asyncio.sleep(poll_interval_seconds)
            await websocket.send_json(
                {
                    "type": "stream_closed",
                    "engagement_id": engagement_id,
                    "cursor": cursor,
                    "sent_count": sent_count,
                    "reason": (
                        "max_events"
                        if sent_count >= max_events
                        else "idle_timeout"
                    ),
                }
            )
            await websocket.close()
        except WebSocketDisconnect:
            return
