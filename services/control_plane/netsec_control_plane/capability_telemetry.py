"""Capability usage telemetry and stage funnel.

The platform must know which capabilities (native tools, skills, MCP,
knowledge) are actually exercised per engagement, and where effort is lost
across stages.  This module records tool usage and stage-gate outcomes, and
projects a compact snapshot (by-source totals, top tools, stage funnel,
channel difficulty distribution) for operators and the dashboard.
"""

from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError


CAPABILITY_TELEMETRY_SCHEMA_VERSION = "netsec.capability_telemetry/1"


class ToolUsageRow(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement_id: str
    tool_id: str
    source: str = "native"
    count: int = 0
    last_used_at: datetime | None = None


class StageFunnelRow(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement_id: str
    stage: str
    entered_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    last_evaluated_at: datetime | None = None
    passed: bool | None = None
    blocker: str = Field(default="", max_length=2000)
    evaluations: int = 0


class CapabilityTelemetryStore:
    """Persisted usage telemetry (JSON, thread-safe)."""

    def __init__(self, path: str | Path = "runtime/state/capability-telemetry.json") -> None:
        self.path = Path(path)
        self._lock = threading.RLock()

    def record_tool_usage(
        self,
        engagement_id: str,
        tool_ids: tuple[str, ...],
        *,
        phase: str = "",
    ) -> None:
        if not tool_ids:
            return
        now = datetime.now(timezone.utc)
        with self._lock:
            document = self._read()
            rows = list(document.usage)
            by_id = {row.tool_id: row for row in rows}
            for raw in tool_ids:
                tool_id = str(raw or "").strip()
                if not tool_id:
                    continue
                source = classify_tool_source(tool_id)
                key = f"{tool_id}|{phase}"
                current = by_id.get(key)
                if current is None:
                    by_id[key] = ToolUsageRow(
                        engagement_id=engagement_id,
                        tool_id=tool_id,
                        source=source,
                        count=1,
                        last_used_at=now,
                    )
                else:
                    by_id[key] = current.model_copy(
                        update={
                            "count": current.count + 1,
                            "last_used_at": now,
                        }
                    )
            rows = list(by_id.values())
            self._write(
                document.model_copy(
                    update={
                        "usage": tuple(rows[-2000:]),
                        "updated_at": now,
                    }
                )
            )

    def record_stage_gate(
        self,
        engagement_id: str,
        *,
        stage: str,
        passed: bool,
        blocker: str,
    ) -> None:
        now = datetime.now(timezone.utc)
        with self._lock:
            document = self._read()
            rows = list(document.funnel)
            index = next(
                (
                    i
                    for i, row in enumerate(rows)
                    if row.engagement_id == engagement_id and row.stage == stage
                ),
                None,
            )
            if index is None:
                rows.append(
                    StageFunnelRow(
                        engagement_id=engagement_id,
                        stage=stage,
                        entered_at=now,
                        last_evaluated_at=now,
                        passed=passed,
                        blocker=blocker,
                        evaluations=1,
                    )
                )
            else:
                current = rows[index]
                rows[index] = current.model_copy(
                    update={
                        "last_evaluated_at": now,
                        "passed": passed,
                        "blocker": blocker,
                        "evaluations": current.evaluations + 1,
                    }
                )
            self._write(
                document.model_copy(
                    update={
                        "funnel": tuple(rows[-200:]),
                        "updated_at": now,
                    }
                )
            )

    def snapshot(
        self,
        engagement_id: str,
        *,
        channel_entries: tuple[Any, ...] = (),
        registered_tool_ids: tuple[str, ...] = (),
    ) -> dict[str, Any]:
        document = self._read()
        usage = [
            row
            for row in document.usage
            if row.engagement_id == engagement_id
        ]
        by_source: dict[str, int] = {}
        for row in usage:
            by_source[row.source] = by_source.get(row.source, 0) + row.count
        top_tools = sorted(
            usage,
            key=lambda row: row.count,
            reverse=True,
        )[:20]
        funnel = [
            row
            for row in document.funnel
            if row.engagement_id == engagement_id
        ]
        difficulty: dict[str, int] = {}
        for entry in channel_entries:
            tractability = str(getattr(entry, "difficulty", None).tractability if hasattr(entry, "difficulty") and entry.difficulty else "unknown")
            difficulty[tractability] = difficulty.get(tractability, 0) + 1
        used_ids = {row.tool_id for row in usage}
        unused_registered = tuple(
            sorted(tool_id for tool_id in registered_tool_ids if tool_id not in used_ids)
        )
        return {
            "schema_version": CAPABILITY_TELEMETRY_SCHEMA_VERSION,
            "engagement_id": engagement_id,
            "usage_count": len(usage),
            "by_source": by_source,
            "top_tools": [
                {
                    "tool_id": row.tool_id,
                    "source": row.source,
                    "count": row.count,
                    "last_used_at": row.last_used_at.isoformat() if row.last_used_at else "",
                }
                for row in top_tools
            ],
            "stage_funnel": [
                {
                    "stage": row.stage,
                    "entered_at": row.entered_at.isoformat(),
                    "last_evaluated_at": row.last_evaluated_at.isoformat() if row.last_evaluated_at else "",
                    "passed": row.passed,
                    "blocker": row.blocker,
                    "evaluations": row.evaluations,
                }
                for row in sorted(funnel, key=lambda item: item.entered_at)
            ],
            "channel_difficulty_distribution": difficulty,
            "unused_registered_count": len(unused_registered),
            "unused_registered": list(unused_registered[:200]),
        }

    def _read(self) -> Any:
        if not self.path.is_file():
            return _Document(usage=(), funnel=())
        try:
            payload = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return _Document(usage=(), funnel=())
        try:
            return _Document.model_validate(payload)
        except ValidationError:
            return _Document(usage=(), funnel=())

    def _write(self, document: Any) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_suffix(f"{self.path.suffix}.tmp")
        temporary.write_text(
            json.dumps(document.model_dump(mode="json"), ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        temporary.replace(self.path)


def classify_tool_source(tool_id: str) -> str:
    """Classify a tool call by capability family."""

    if tool_id.startswith("external_mcp:"):
        return "mcp"
    if tool_id.startswith("skill_"):
        return "skill"
    if tool_id.startswith("knowledge_") or tool_id in {"knowledge_search", "knowledge_get_chunk", "knowledge_get_section", "knowledge_verify_citation"}:
        return "knowledge"
    if tool_id.startswith("interaction_"):
        return "interaction"
    return "native"


class _Document(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = CAPABILITY_TELEMETRY_SCHEMA_VERSION
    usage: tuple[ToolUsageRow, ...] = Field(default_factory=tuple)
    funnel: tuple[StageFunnelRow, ...] = Field(default_factory=tuple)
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
