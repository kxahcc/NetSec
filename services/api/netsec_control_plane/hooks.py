from __future__ import annotations
from __future__ import annotations
from .event_emitter import emit_control_plane_event

import json
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class HookRule:
    hook_id: str
    event_patterns: tuple[str, ...] = ("agent_runtime.",)
    actions: tuple[str, ...] = ("notify",)
    script: str = ""
    enabled: bool = True


class HookRegistry:
    def __init__(self, config_path: str | Path) -> None:
        self.config_path = Path(config_path)

    def _load(self) -> list[dict[str, Any]]:
        if not self.config_path.exists():
            return []
        try:
            raw = json.loads(self.config_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return []
        return raw if isinstance(raw, list) else []

    def _save(self, rows: list[dict[str, Any]]) -> None:
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        self.config_path.write_text(
            json.dumps(rows, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )

    def list(self) -> tuple[HookRule, ...]:
        return tuple(HookRule(**row) for row in self._load() if isinstance(row, dict))

    def upsert(self, rule: HookRule) -> HookRule:
        rows = self._load()
        rows = [row for row in rows if row.get("hook_id") != rule.hook_id]
        rows.append(rule.__dict__)
        self._save(rows)
        return rule

    def delete(self, hook_id: str) -> bool:
        rows = self._load()
        remaining = [row for row in rows if row.get("hook_id") != hook_id]
        if len(remaining) == len(rows):
            return False
        self._save(remaining)
        return True


def match_hook(hook: HookRule, event_type: str) -> bool:
    return any(event_type.startswith(pattern) for pattern in hook.event_patterns)


def dispatch_hooks(
    registry: HookRegistry,
    store: Any,
    engagement_id: str,
    event: Any,
    *,
    script_timeout_seconds: float = 10.0,
) -> tuple[dict[str, Any], ...]:
    """Evaluate configured hooks for one event and record every action (G52)."""

    event_type = str(event.event_type or "")
    results: list[dict[str, Any]] = []
    for hook in registry.list():
        if not hook.enabled or not match_hook(hook, event_type):
            continue
        action_results: dict[str, Any] = {}
        for action in hook.actions:
            if action == "pause":
                action_results["pause"] = "requested"
            elif action == "notify":
                action_results["notify"] = "queued"
            elif action == "auto_approve":
                action_results["auto_approve"] = "requested_for_review"
            elif action == "script" and hook.script:
                try:
                    completed = subprocess.run(
                        [hook.script],
                        capture_output=True,
                        text=True,
                        timeout=script_timeout_seconds,
                        shell=True,
                        # Never let a hook inherit an open stdin: a hook that
                        # reads it would hang the governance dispatch.
                        stdin=subprocess.DEVNULL,
                    )
                    action_results["script"] = {
                        "returncode": completed.returncode,
                        "stdout_preview": completed.stdout[:500],
                    }
                except Exception as exc:  # noqa: BLE001 - hook failures are audited, not fatal.
                    action_results["script"] = {"error": str(exc)[:300]}
        emit_control_plane_event(store,
            engagement_id,
            event_type="hook.dispatched",
            actor="system:hooks",
            payload={
                "hook_id": hook.hook_id,
                "trigger_event_id": event.event_id,
                "trigger_event_type": event_type,
                "actions": list(hook.actions),
                "action_results": action_results,
            },
        )
        results.append(
            {
                "hook_id": hook.hook_id,
                "trigger_event_type": event_type,
                "actions": list(hook.actions),
                "action_results": action_results,
            }
        )
    return tuple(results)
