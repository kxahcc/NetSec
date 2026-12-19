from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class ScheduleRule:
    schedule_id: str
    cron: str
    action: str = "rescan"
    engagement_id: str = ""
    payload: dict[str, Any] = None  # type: ignore[assignment]
    enabled: bool = True


class ScheduleRegistry:
    def __init__(self, config_path: str | Path) -> None:
        self.config_path = Path(config_path)

    def list(self) -> tuple[ScheduleRule, ...]:
        if not self.config_path.exists():
            return ()
        try:
            raw = json.loads(self.config_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return ()
        return tuple(
            ScheduleRule(**row) for row in (raw if isinstance(raw, list) else []) if isinstance(row, dict)
        )

    def upsert(self, rule: ScheduleRule) -> ScheduleRule:
        rows = [
            rule.__dict__ if item.get("schedule_id") == rule.schedule_id else item
            for item in self._load()
        ]
        if not any(item.get("schedule_id") == rule.schedule_id for item in rows):
            rows.append(rule.__dict__)
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        self.config_path.write_text(json.dumps(rows, ensure_ascii=False, indent=2), encoding="utf-8")
        return rule

    def delete(self, schedule_id: str) -> bool:
        rows = [item for item in self._load() if item.get("schedule_id") != schedule_id]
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


def cron_matches(expr: str, moment: datetime) -> bool:
    """Minimal 5-field cron matcher: minute hour day month weekday."""

    parts = [part.strip() for part in expr.split()]
    if len(parts) != 5:
        return False
    minute, hour, day, month, weekday = parts
    return (
        _field_matches(minute, moment.minute)
        and _field_matches(hour, moment.hour)
        and _field_matches(day, moment.day)
        and _field_matches(month, moment.month)
        and _field_matches(weekday, moment.weekday())
    )


def _field_matches(field: str, value: int) -> bool:
    if field == "*":
        return True
    if "/" in field:
        base, step = field.split("/", 1)
        if base in {"*", "0"} and int(step) > 0:
            return value % int(step) == 0
    if "," in field:
        return any(_field_matches(part, value) for part in field.split(","))
    if "-" in field:
        start, end = field.split("-", 1)
        return int(start) <= value <= int(end)
    try:
        return int(field) == value
    except ValueError:
        return False


def due_schedules(registry: ScheduleRegistry, now: datetime) -> tuple[ScheduleRule, ...]:
    return tuple(
        rule
        for rule in registry.list()
        if rule.enabled and cron_matches(rule.cron, now)
    )
