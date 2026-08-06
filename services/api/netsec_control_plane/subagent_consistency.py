"""Sub-agent parallel state consistency checks.

Multiple agents run in parallel against the same engagement; their state must
stay consistent: every spawned agent must terminate, messages must only target
known agents, and no agent may leave the graph in a parked/waiting state
forever.  This module projects agent-graph events into a deterministic
consistency report so operators can catch coordination bugs before results
are trusted.
"""

from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, ValidationError


SUBAGENT_CONSISTENCY_SCHEMA_VERSION = "netsec.subagent_consistency/1"


class ConsistencyCheck(BaseModel):
    model_config = ConfigDict(extra="forbid")

    check_id: str
    status: Literal["ok", "warn", "fail"]
    detail: str = Field(default="", max_length=2000)


class AgentConsistencyReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    report_id: str
    engagement_id: str
    passed: bool
    checks: tuple[ConsistencyCheck, ...] = Field(default_factory=tuple)
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class AgentConsistencyStore:
    """Persisted consistency reports (JSON, thread-safe)."""

    def __init__(self, path: str | Path = "runtime/state/subagent-consistency.json") -> None:
        self.path = Path(path)
        self._lock = threading.RLock()

    def record(self, report: AgentConsistencyReport) -> AgentConsistencyReport:
        with self._lock:
            document = self._read()
            rows = list(document.reports)
            rows.append(report)
            self._write(document.model_copy(update={"reports": tuple(rows[-200:])}))
        return report

    def latest(self, engagement_id: str) -> AgentConsistencyReport | None:
        matches = [
            row for row in self._read().reports if row.engagement_id == engagement_id
        ]
        if not matches:
            return None
        return max(matches, key=lambda item: item.created_at)

    def _read(self) -> Any:
        if not self.path.is_file():
            return _Document(reports=())
        try:
            payload = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return _Document(reports=())
        try:
            return _Document.model_validate(payload)
        except ValidationError:
            return _Document(reports=())

    def _write(self, document: Any) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_suffix(f"{self.path.suffix}.tmp")
        temporary.write_text(
            json.dumps(document.model_dump(mode="json"), ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        temporary.replace(self.path)


def check_agent_consistency(
    events: tuple[Any, ...],
    *,
    engagement_id: str = "",
) -> AgentConsistencyReport:
    """Project agent-graph events into deterministic consistency checks."""

    spawned: dict[str, dict[str, Any]] = {}
    terminated: set[str] = set()
    delivered_to: dict[str, int] = {}
    for event in events:
        event_type = str(getattr(event, "event_type", "") or "")
        payload = getattr(event, "payload", None)
        if not isinstance(payload, dict):
            payload = {}
        if event_type == "agent_graph.registered":
            agent_id = str(payload.get("agent_id") or "").strip()
            if agent_id:
                spawned[agent_id] = {
                    "parent_id": str(payload.get("parent_id") or ""),
                    "name": str(payload.get("name") or agent_id),
                }
        elif event_type in {"agent_graph.completed", "agent_graph.stopped"}:
            agent_id = str(payload.get("agent_id") or "").strip()
            if agent_id:
                terminated.add(agent_id)
        elif event_type == "agent_graph.message_delivered":
            target = str(payload.get("target_agent_id") or "").strip()
            if target:
                delivered_to[target] = delivered_to.get(target, 0) + 1
    checks: list[ConsistencyCheck] = []
    dangling = [
        f"{agent_id} ({spawned[agent_id]['name']})"
        for agent_id in sorted(spawned)
        if agent_id not in terminated
    ]
    checks.append(
        ConsistencyCheck(
            check_id="dangling_agents",
            status="fail" if dangling else "ok",
            detail=(
                f"{len(dangling)} spawned agent(s) never terminated: {', '.join(dangling[:8])}"
                if dangling
                else "all spawned agents terminated"
            ),
        )
    )
    unknown_targets = sorted(target for target in delivered_to if target not in spawned)
    checks.append(
        ConsistencyCheck(
            check_id="message_to_unknown_agent",
            status="fail" if unknown_targets else "ok",
            detail=(
                f"{len(unknown_targets)} delivered message(s) targeted unknown agents: "
                + ", ".join(unknown_targets[:8])
                if unknown_targets
                else "all messages targeted registered agents"
            ),
        )
    )
    never_messaged = [
        agent_id for agent_id in sorted(spawned) if delivered_to.get(agent_id, 0) == 0
    ]
    checks.append(
        ConsistencyCheck(
            check_id="agents_never_messaged",
            status="warn" if len(never_messaged) > len(spawned) // 2 else "ok",
            detail=(
                f"{len(never_messaged)} spawned agent(s) received no messages"
                if never_messaged
                else "all spawned agents received at least one message"
            ),
        )
    )
    passed = all(check.status == "ok" for check in checks)
    return AgentConsistencyReport(
        report_id=f"consistency_{uuid4().hex[:16]}",
        engagement_id=engagement_id,
        passed=passed,
        checks=tuple(checks),
    )


class _Document(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = SUBAGENT_CONSISTENCY_SCHEMA_VERSION
    reports: tuple[AgentConsistencyReport, ...] = Field(default_factory=tuple)
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
