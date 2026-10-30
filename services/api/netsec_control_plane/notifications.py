from __future__ import annotations
from __future__ import annotations
from .event_emitter import emit_control_plane_event

import json
import time
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError


@dataclass(frozen=True)
class NotificationRule:
    rule_id: str
    event_types: tuple[str, ...] = ("agent_runtime.worker_reported", "agent_runtime.task_created")
    channel: str = "desktop"
    webhook_url: str = ""
    enabled: bool = True
    dedupe_window_seconds: int = 300
    rate_limit_per_hour: int = 10


class NotificationRegistry:
    def __init__(self, config_path: str | Path) -> None:
        self.config_path = Path(config_path)

    def list(self) -> tuple[NotificationRule, ...]:
        if not self.config_path.exists():
            return ()
        try:
            raw = json.loads(self.config_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return ()
        return tuple(
            NotificationRule(**row)
            for row in (raw if isinstance(raw, list) else [])
            if isinstance(row, dict)
        )

    def upsert(self, rule: NotificationRule) -> NotificationRule:
        rows = [
            rule.__dict__ if item.get("rule_id") == rule.rule_id else item
            for item in self._load()
        ]
        if not any(item.get("rule_id") == rule.rule_id for item in rows):
            rows.append(rule.__dict__)
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        self.config_path.write_text(json.dumps(rows, ensure_ascii=False, indent=2), encoding="utf-8")
        return rule

    def delete(self, rule_id: str) -> bool:
        rows = [item for item in self._load() if item.get("rule_id") != rule_id]
        if len(rows) == len(self._load()):
            return False
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        self.config_path.write_text(json.dumps(rows, ensure_ascii=False, indent=2), encoding="utf-8")
        return True

    def _load(self) -> list[dict[str, Any]]:
        if not self.config_path.exists():
            return []
        try:
            raw = json.loads(self.config_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return []
        return raw if isinstance(raw, list) else []


def ensure_default_notification_rules(registry: NotificationRegistry) -> tuple[NotificationRule, ...]:
    """Seed out-of-box rules for gates and terminal failures (G57).

    Tool/model call failures and per-turn deferred states are normal process
    noise inside an Agent loop and must not pop desktop notifications (a
    long run can emit hundreds of them).  Only events a human actually has to
    act on notify by default: a gate waiting for approval, and a terminal
    task failure that ended the work item.
    """
    defaults = (
        NotificationRule(
            rule_id="gate-waiting",
            event_types=("agent_runtime.worker_reported:waiting_user", "action_request.created"),
            channel="desktop",
        ),
        NotificationRule(
            rule_id="task-failed",
            event_types=("agent_runtime.worker_reported:failed",),
            channel="desktop",
        ),
        NotificationRule(
            rule_id="budget-exceeded",
            event_types=("agent_runtime.task_blocked",),
            channel="desktop",
            enabled=False,
        ),
    )
    # Upsert defaults so existing deployments converge to the quieter rules
    # instead of keeping noisy pre-migration rules forever.
    for rule in defaults:
        registry.upsert(rule)
    return registry.list()


class NotificationOutbox:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)

    def enqueue(self, notification: dict[str, Any]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(notification, ensure_ascii=False) + "\n")

    def recent(self, rule_id: str, event_type: str, *, window_seconds: int) -> tuple[dict[str, Any], ...]:
        if not self.path.exists():
            return ()
        cutoff = time.time() - window_seconds
        rows: list[dict[str, Any]] = []
        for line in self.path.read_text(encoding="utf-8").splitlines():
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            if (
                row.get("rule_id") == rule_id
                and row.get("event_type") == event_type
                and float(row.get("enqueued_at_epoch") or 0) >= cutoff
            ):
                rows.append(row)
        return tuple(rows)

    def list(self, *, limit: int = 100) -> tuple[dict[str, Any], ...]:
        if not self.path.exists():
            return ()
        rows: list[dict[str, Any]] = []
        for line in self.path.read_text(encoding="utf-8").splitlines():
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        return tuple(rows[-limit:])


def dispatch_notifications(
    registry: NotificationRegistry,
    outbox: NotificationOutbox,
    store: Any,
    engagement_id: str,
    event: Any,
    *,
    dry_run: bool = False,
) -> tuple[dict[str, Any], ...]:
    """Evaluate notification rules for one event; enqueue and audit (G57)."""

    event_type = str(event.event_type or "")
    results: list[dict[str, Any]] = []
    for rule in registry.list():
        if not rule.enabled or not _rule_matches(rule, event_type, event):
            continue
        if outbox.recent(rule.rule_id, event_type, window_seconds=rule.dedupe_window_seconds):
            continue
        notification = {
            "rule_id": rule.rule_id,
            "event_type": event_type,
            "status": _event_status(event),
            "event_id": event.event_id,
            "channel": rule.channel,
            "webhook_url": rule.webhook_url if rule.channel == "webhook" else "",
            "message": f"NetSec event {event_type} ({event.event_id})",
            "enqueued_at": datetime.now(timezone.utc).isoformat(),
            "enqueued_at_epoch": time.time(),
            "enqueued_at_monotonic": time.monotonic(),
        }
        if not dry_run:
            outbox.enqueue(notification)
            if rule.channel == "webhook" and rule.webhook_url:
                try:
                    req = urllib.request.Request(
                        rule.webhook_url,
                        data=json.dumps(notification).encode("utf-8"),
                        headers={"Content-Type": "application/json"},
                        method="POST",
                    )
                    with urllib.request.urlopen(req, timeout=10.0):
                        pass
                except (HTTPError, URLError, OSError):
                    pass
        emit_control_plane_event(store,
            engagement_id,
            event_type="notification.dispatched",
            actor="system:notifications",
            payload={
                "rule_id": rule.rule_id,
                "event_type": event_type,
                "event_id": event.event_id,
                "channel": rule.channel,
                "dry_run": dry_run,
            },
        )
        results.append(notification)
    return tuple(results)


def _rule_matches(rule: NotificationRule, event_type: str, event: Any) -> bool:
    status = _event_status(event)
    for pattern in rule.event_types:
        if pattern == event_type:
            return True
        if ":" in pattern and pattern == f"{event_type}:{status}":
            return True
    return False


def _event_status(event: Any) -> str:
    payload = getattr(event, "payload", None)
    if isinstance(payload, dict):
        status = payload.get("status")
        if isinstance(status, str) and status:
            return status
        task = payload.get("task")
        if isinstance(task, dict):
            status = task.get("status")
            if isinstance(status, str) and status:
                return status
    return ""
