from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class PlaybookStep:
    title: str
    tool_id: str
    arguments_template: dict[str, Any] = field(default_factory=dict)
    evidence_required: bool = True
    gate: bool = False


@dataclass(frozen=True)
class Playbook:
    playbook_id: str
    name: str
    version: str = "1.0"
    description: str = ""
    steps: tuple[PlaybookStep, ...] = ()
    enabled: bool = True


class PlaybookRegistry:
    def __init__(self, defaults_path: str | Path, runtime_path: str | Path) -> None:
        self.defaults_path = Path(defaults_path)
        self.runtime_path = Path(runtime_path)

    def _load(self) -> tuple[Playbook, ...]:
        rows: list[dict[str, Any]] = []
        for path in (self.defaults_path, self.runtime_path):
            if not path.exists():
                continue
            try:
                raw = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            rows.extend(item for item in (raw if isinstance(raw, list) else []) if isinstance(item, dict))
        return tuple(_playbook_from_row(row) for row in rows)

    def list(self) -> tuple[Playbook, ...]:
        return self._load()

    def get(self, playbook_id: str) -> Playbook | None:
        return next((item for item in self.list() if item.playbook_id == playbook_id), None)


def _playbook_from_row(row: dict[str, Any]) -> Playbook:
    steps = tuple(
        PlaybookStep(
            title=str(step.get("title") or ""),
            tool_id=str(step.get("tool_id") or ""),
            arguments_template=dict(step.get("arguments_template") or {}),
            evidence_required=bool(step.get("evidence_required", True)),
            gate=bool(step.get("gate", False)),
        )
        for step in (row.get("steps") or [])
        if isinstance(step, dict)
    )
    return Playbook(
        playbook_id=str(row.get("playbook_id") or ""),
        name=str(row.get("name") or ""),
        version=str(row.get("version") or "1.0"),
        description=str(row.get("description") or ""),
        steps=steps,
        enabled=bool(row.get("enabled", True)),
    )


def render_arguments(template: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
    rendered: dict[str, Any] = {}
    for key, value in template.items():
        if isinstance(value, str):
            rendered[key] = _substitute(value, context)
        elif isinstance(value, list):
            rendered[key] = [_substitute(str(item), context) for item in value]
        elif isinstance(value, dict):
            rendered[key] = render_arguments(value, context)
        else:
            rendered[key] = value
    return rendered


def _substitute(text: str, context: dict[str, Any]) -> str:
    def replace(match: re.Match[str]) -> str:
        key = match.group(1)
        return str(context.get(key, match.group(0)))

    return re.sub(r"\{([a-zA-Z0-9_.]+)\}", replace, text)


def playbook_run_payload(playbook: Playbook, context: dict[str, Any]) -> dict[str, Any]:
    return {
        "playbook_id": playbook.playbook_id,
        "playbook_name": playbook.name,
        "version": playbook.version,
        "context": context,
        "steps": [
            {
                "title": step.title,
                "tool_id": step.tool_id,
                "arguments": render_arguments(step.arguments_template, context),
                "evidence_required": step.evidence_required,
                "gate": step.gate,
            }
            for step in playbook.steps
        ],
    }


def summarize_playbook_runs(events: tuple[Any, ...]) -> dict[str, Any]:
    """Aggregate playbook run outcomes from durable events (G55)."""

    runs: dict[str, dict[str, Any]] = {}
    step_outcomes: dict[str, dict[str, int]] = {}
    for event in events:
        payload = event.payload if isinstance(event.payload, dict) else {}
        if event.event_type == "playbook.run_started":
            playbook_id = str(payload.get("playbook_id") or "")
            runs.setdefault(
                playbook_id,
                {
                    "playbook_id": playbook_id,
                    "name": str(payload.get("playbook_name") or playbook_id),
                    "version": str(payload.get("version") or ""),
                    "run_count": 0,
                    "completed": 0,
                    "failed": 0,
                    "success_rate": 0.0,
                },
            )["run_count"] += 1
        elif event.event_type == "agent_runtime.worker_reported":
            metadata = payload.get("metadata") if isinstance(payload.get("metadata"), dict) else {}
            playbook_id = str(metadata.get("playbook_id") or "")
            raw_step = metadata.get("playbook_step_index")
            if not playbook_id:
                nested = metadata.get("task_metadata_slice") if isinstance(metadata.get("task_metadata_slice"), dict) else {}
                playbook_id = str(nested.get("playbook_id") or "")
                if raw_step is None:
                    raw_step = nested.get("playbook_step_index")
            step_index = int(raw_step) if raw_step is not None else -1
            if not playbook_id or step_index < 0:
                continue
            key = f"{playbook_id}:{step_index}"
            bucket = step_outcomes.setdefault(key, {"completed": 0, "failed": 0})
            status = str(payload.get("status") or "")
            if status == "completed":
                bucket["completed"] += 1
            elif status in {"failed", "deferred", "blocked"}:
                bucket["failed"] += 1
    for key, bucket in step_outcomes.items():
        playbook_id = key.split(":", 1)[0]
        row = runs.setdefault(
            playbook_id,
            {
                "playbook_id": playbook_id,
                "name": playbook_id,
                "version": "",
                "run_count": 0,
                "completed": 0,
                "failed": 0,
                "success_rate": 0.0,
            },
        )
        row["completed"] += bucket["completed"]
        row["failed"] += bucket["failed"]
    for row in runs.values():
        attempts = row["completed"] + row["failed"]
        row["success_rate"] = round(row["completed"] / max(1, attempts), 3) if attempts else 0.0
    return {
        "playbook_count": len(runs),
        "runs": sorted(runs.values(), key=lambda item: item["playbook_id"]),
    }
