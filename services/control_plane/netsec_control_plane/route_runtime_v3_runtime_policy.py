"""Settings API for V4.5 global runtime policy and local notifications."""

from __future__ import annotations

from typing import Any, Callable

from fastapi import APIRouter, HTTPException, Query, Request

from .runtime_v3_runtime_policy_models import (
    NotificationInboxView,
    NotificationMutationResponse,
    RuntimePolicyUpdateRequest,
    RuntimePolicyView,
)
from .runtime_v3_runtime_policy_store import RuntimePolicyRevisionConflict


def _policy_view(
    *,
    policy_service: Any,
    product_service: Any,
    trigger_service: Any | None,
    notification_service: Any | None,
) -> RuntimePolicyView:
    view = policy_service.view()
    live: dict[str, Any] = {
        "admission": product_service.admission_service.snapshot(),
    }
    if trigger_service is not None:
        live["triggers"] = trigger_service.quota_usage()
    if notification_service is not None:
        inbox = notification_service.inbox(limit=1)
        live["notifications"] = {
            "enabled": inbox.enabled,
            "retention_limit": inbox.retention_limit,
            "unread_count": inbox.unread_count,
            "total_count": inbox.total_count,
        }
    return view.model_copy(update={"live": live})


def register_runtime_v3_runtime_policy_routes(
    router: APIRouter,
    *,
    policy_service: Any,
    notification_service: Any | None,
    product_service: Any,
    trigger_service: Any | None,
    actor_resolver: Callable[[Request], str],
) -> None:
    def current_view() -> RuntimePolicyView:
        return _policy_view(
            policy_service=policy_service,
            product_service=product_service,
            trigger_service=trigger_service,
            notification_service=notification_service,
        )

    @router.get("/runtime-policy", response_model=RuntimePolicyView)
    def get_runtime_policy() -> RuntimePolicyView:
        return current_view()

    @router.put("/runtime-policy", response_model=RuntimePolicyView)
    def update_runtime_policy(
        request: RuntimePolicyUpdateRequest,
        http_request: Request,
    ) -> RuntimePolicyView:
        resolved_actor = actor_resolver(http_request)
        effective = request.model_copy(
            update={"actor_id": resolved_actor or request.actor_id}
        )
        try:
            policy_service.update(effective)
        except RuntimePolicyRevisionConflict as exc:
            raise HTTPException(
                status_code=409,
                detail={"code": "policy_revision_conflict", "message": str(exc)},
            ) from exc
        return current_view()

    if notification_service is not None:

        @router.get("/notifications", response_model=NotificationInboxView)
        def list_notifications(
            unread_only: bool = Query(default=False),
            limit: int = Query(default=50, ge=1, le=200),
        ) -> NotificationInboxView:
            return notification_service.inbox(
                limit=limit,
                unread_only=unread_only,
            )

        @router.post(
            "/notifications:read-all",
            response_model=NotificationMutationResponse,
        )
        def mark_all_notifications_read() -> NotificationMutationResponse:
            return notification_service.mark_all_read()

        @router.post(
            "/notifications/{notification_id}:read",
            response_model=NotificationMutationResponse,
        )
        def mark_notification_read(
            notification_id: str,
        ) -> NotificationMutationResponse:
            try:
                return notification_service.mark_read(notification_id)
            except KeyError:
                raise HTTPException(
                    status_code=404,
                    detail="notification not found",
                ) from None


__all__ = ["register_runtime_v3_runtime_policy_routes"]
