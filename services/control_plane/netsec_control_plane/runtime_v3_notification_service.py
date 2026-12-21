"""Local in-product notification outbox for terminal Runtime V3 Runs."""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

from .runtime_v3_runtime_policy_models import (
    NotificationInboxView,
    NotificationMutationResponse,
    NotificationPolicy,
    NotificationRecord,
)


_TERMINAL_SEVERITY = {
    "succeeded": "info",
    "partial": "warning",
    "failed": "error",
    "cancelled": "warning",
}


class RuntimeV3NotificationService:
    """Produce and read the single-operator local notification outbox."""

    def __init__(
        self,
        *,
        product_store: Any,
        runtime_store: Any,
        policy_provider: Callable[[], NotificationPolicy],
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self.product_store = product_store
        self.runtime_store = runtime_store
        self.policy_provider = policy_provider
        self._clock = clock or (lambda: datetime.now(timezone.utc))

    def notify_terminal(self, run_id: str) -> NotificationRecord | None:
        policy = self.policy_provider()
        if not policy.enabled:
            return None
        try:
            row = self.runtime_store.run_row(run_id)
        except Exception:  # noqa: BLE001 - missing run cannot notify
            return None
        status = str(row.get("status") or "")
        severity = _TERMINAL_SEVERITY.get(status)
        if severity is None:
            return None
        try:
            task = self.runtime_store.task(run_id)
            metadata = task.metadata if isinstance(task.metadata, dict) else {}
        except Exception:  # noqa: BLE001 - project association is optional
            metadata = {}
        project_id = str(metadata.get("project_id") or "")
        if not project_id:
            try:
                link = self.product_store.get_run_link(run_id)
            except Exception:  # noqa: BLE001 - legacy/non-session run
                link = None
            project_id = str(getattr(link, "project_id", "") or "")
        reason = str(
            row.get("terminal_reason")
            or row.get("reason")
            or ""
        )
        now = self._clock().astimezone(timezone.utc)
        record = NotificationRecord(
            notification_id=f"ntf-{uuid4().hex}",
            project_id=project_id,
            run_id=str(run_id),
            event_kind="run_terminal",
            severity=severity,
            title=f"Run {status}",
            message=reason,
            metadata={
                "status": status,
                "reason": reason,
                "project_id": project_id,
            },
            created_at=now,
            read_at=None,
            dedupe_key=f"run_terminal:{run_id}",
        )
        return self.product_store.insert_notification(
            record,
            retention_limit=policy.retention_limit,
        )

    def inbox(
        self,
        *,
        limit: int = 50,
        unread_only: bool = False,
    ) -> NotificationInboxView:
        policy = self.policy_provider()
        total_count, unread_count = self.product_store.notification_counts()
        return NotificationInboxView(
            enabled=policy.enabled,
            retention_limit=policy.retention_limit,
            unread_count=unread_count,
            total_count=total_count,
            items=self.product_store.list_notifications(
                limit=limit,
                unread_only=unread_only,
            ),
        )

    def mark_read(self, notification_id: str) -> NotificationMutationResponse:
        now = self._clock().astimezone(timezone.utc)
        record = self.product_store.mark_notification_read(
            notification_id,
            now=now,
        )
        if record is None:
            raise KeyError(notification_id)
        _total, unread_count = self.product_store.notification_counts()
        return NotificationMutationResponse(
            updated=1,
            unread_count=unread_count,
            updated_at=now,
        )

    def mark_all_read(self) -> NotificationMutationResponse:
        now = self._clock().astimezone(timezone.utc)
        updated = self.product_store.mark_all_notifications_read(now=now)
        _total, unread_count = self.product_store.notification_counts()
        return NotificationMutationResponse(
            updated=updated,
            unread_count=unread_count,
            updated_at=now,
        )

    def trim_to_policy(self) -> int:
        policy = self.policy_provider()
        return self.product_store.trim_notifications(
            retention_limit=policy.retention_limit
        )


__all__ = ["RuntimeV3NotificationService"]
