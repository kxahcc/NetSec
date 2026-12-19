"""Dynamic Agent collaboration graph for NetSec Agent V2.

The Agent graph is a pure event-driven projection: every mutation is recorded
as an ``agent_graph.*`` event in the control-plane event stream, and
``build_agent_graph_snapshot`` reconstructs the tree from those events.  This
mirrors the authoritative runtime-task projection and makes the graph durable
across restarts without a separate mutable store.

The graph complements (never replaces) the existing Runtime Task tree:
``agent_id`` for a subagent is its runtime ``task_id``, so the two projections
stay aligned and the existing Worker Pool can claim subagent tasks normally.
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from netsec_v2_contracts import AgentEvent


AgentGraphAgentStatus = Literal[
    "running",
    "waiting",
    "completed",
    "stopped",
    "failed",
    "crashed",
]
AgentGraphMessageType = Literal["query", "instruction", "information", "completion"]
AgentGraphMessagePriority = Literal["low", "normal", "high", "urgent"]

_ACTIVE_STATUSES = frozenset({"running", "waiting"})


class AgentGraphAgent(BaseModel):
    model_config = ConfigDict(extra="forbid")

    agent_id: str
    engagement_id: str
    parent_id: str | None = None
    name: str
    role: str = "supervisor"
    worker_kind: str = "supervisor"
    task_id: str = ""
    skills: tuple[str, ...] = Field(default_factory=tuple)
    objective: str = ""
    status: AgentGraphAgentStatus = "running"
    pending_message_count: int = Field(default=0, ge=0)
    message_count: int = Field(default=0, ge=0)
    scope_snapshot_id: str = ""
    risk_mode: str = ""
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    metadata: dict[str, Any] = Field(default_factory=dict)


class AgentGraphMessage(BaseModel):
    model_config = ConfigDict(extra="forbid")

    message_id: str
    engagement_id: str
    target_agent_id: str
    from_agent_id: str
    message_type: AgentGraphMessageType = "information"
    priority: AgentGraphMessagePriority = "normal"
    content: str
    delivered_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    consumed_at: datetime | None = None


class AgentGraphSnapshot(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["netsec.agent_graph/1"] = "netsec.agent_graph/1"
    engagement_id: str
    generated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    agents: tuple[AgentGraphAgent, ...] = Field(default_factory=tuple)
    messages: tuple[AgentGraphMessage, ...] = Field(default_factory=tuple)
    roots: tuple[str, ...] = Field(default_factory=tuple)
    summary: dict[str, int] = Field(default_factory=dict)


class AgentGraphAgentCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=120)
    task: str = Field(min_length=1, max_length=2000)
    profile: str = Field(default="", max_length=120)
    skills: tuple[str, ...] = Field(default_factory=tuple, max_length=5)
    parent_agent_id: str = Field(default="", max_length=160)
    agent_role: str = Field(default="web_asset_intelligence", max_length=80)
    worker_kind: str = Field(default="subagent", max_length=80)
    priority: int = Field(default=50, ge=0, le=100)
    scope_snapshot_id: str = Field(default="", max_length=160)
    risk_mode: str = Field(default="", max_length=40)
    inherit_context: bool = False
    actor_id: str = Field(default="agent_worker", min_length=1, max_length=120)
    metadata: dict[str, Any] = Field(default_factory=dict)


class AgentGraphMessageRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target_agent_id: str = Field(min_length=1, max_length=160)
    from_agent_id: str = Field(min_length=1, max_length=160)
    message: str = Field(min_length=1, max_length=12000)
    message_type: AgentGraphMessageType = "information"
    priority: AgentGraphMessagePriority = "normal"
    actor_id: str = Field(default="agent_worker", min_length=1, max_length=120)


class AgentGraphAckRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    message_ids: tuple[str, ...] = Field(min_length=1)
    actor_id: str = Field(default="agent_worker", min_length=1, max_length=120)


class AgentGraphWaitRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    agent_id: str = Field(min_length=1, max_length=160)
    reason: str = Field(default="Waiting for messages from other agents", max_length=600)
    timeout_seconds: int = Field(default=600, ge=1, le=86400)
    actor_id: str = Field(default="agent_worker", min_length=1, max_length=120)


class AgentGraphFinishRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    agent_id: str = Field(min_length=1, max_length=160)
    result_summary: str = Field(min_length=1, max_length=6000)
    findings: tuple[str, ...] = Field(default_factory=tuple)
    success: bool = True
    report_to_parent: bool = True
    final_recommendations: tuple[str, ...] = Field(default_factory=tuple)
    # 2.4: evidence refs produced under the child's evidence namespace are
    # handed to the parent for acceptance/merge.  The control plane rejects
    # refs outside the child namespace and records accepted refs on the
    # parent keyed by the child id (race-free merge for concurrent children).
    evidence_refs: tuple[str, ...] = Field(default_factory=tuple, max_length=128)
    accept_evidence: bool = True
    actor_id: str = Field(default="agent_worker", min_length=1, max_length=120)


class AgentGraphStopRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    agent_id: str = Field(min_length=1, max_length=160)
    cascade: bool = True
    reason: str = Field(default="", max_length=600)
    actor_id: str = Field(default="agent_worker", min_length=1, max_length=120)


class AgentGraphMutationResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement_id: str
    event_ids: tuple[str, ...] = Field(default_factory=tuple)
    result: dict[str, Any] = Field(default_factory=dict)
    snapshot: AgentGraphSnapshot


def new_message_id() -> str:
    return f"msg_{uuid.uuid4().hex[:12]}"


def new_agent_id(prefix: str = "agent") -> str:
    return f"{prefix}_{uuid.uuid4().hex[:16]}"


def build_agent_graph_snapshot(
    *,
    engagement_id: str,
    events: tuple[AgentEvent, ...],
) -> AgentGraphSnapshot:
    """Reconstruct the Agent collaboration tree from ``agent_graph.*`` events."""

    agents: dict[str, AgentGraphAgent] = {}
    messages: dict[str, AgentGraphMessage] = {}
    for event in events:
        if not str(event.event_type or "").startswith("agent_graph."):
            continue
        payload = event.payload if isinstance(event.payload, dict) else {}
        event_type = event.event_type
        if event_type == "agent_graph.registered":
            agent_id = str(payload.get("agent_id") or "").strip()
            if not agent_id:
                continue
            agents[agent_id] = AgentGraphAgent(
                agent_id=agent_id,
                engagement_id=engagement_id,
                parent_id=str(payload.get("parent_id") or "") or None,
                name=str(payload.get("name") or agent_id),
                role=str(payload.get("role") or "supervisor"),
                worker_kind=str(payload.get("worker_kind") or "subagent"),
                task_id=str(payload.get("task_id") or agent_id),
                skills=tuple(str(item) for item in payload.get("skills") or ()),
                objective=str(payload.get("objective") or ""),
                status=str(payload.get("status") or "running"),
                scope_snapshot_id=str(payload.get("scope_snapshot_id") or ""),
                risk_mode=str(payload.get("risk_mode") or ""),
                created_at=event.created_at,
                updated_at=event.created_at,
                metadata=dict(payload.get("metadata") or {}),
            )
        elif event_type == "agent_graph.status_changed":
            agent_id = str(payload.get("agent_id") or "").strip()
            current = agents.get(agent_id)
            if current is None:
                continue
            status = str(payload.get("status") or current.status)
            agents[agent_id] = current.model_copy(
                update={
                    "status": status,
                    "updated_at": event.created_at,
                    "metadata": {
                        **current.metadata,
                        **({"status_reason": str(payload.get("reason") or "")} if payload.get("reason") else {}),
                    },
                }
            )
        elif event_type == "agent_graph.message_delivered":
            message = _message_from_payload(payload, engagement_id, event.created_at)
            if message is None:
                continue
            messages[message.message_id] = message
            target = agents.get(message.target_agent_id)
            if target is not None:
                agents[message.target_agent_id] = target.model_copy(
                    update={
                        "pending_message_count": target.pending_message_count + 1,
                        "message_count": target.message_count + 1,
                        "updated_at": event.created_at,
                    }
                )
            sender = agents.get(message.from_agent_id)
            if sender is not None:
                agents[message.from_agent_id] = sender.model_copy(
                    update={
                        "message_count": sender.message_count + 1,
                        "updated_at": event.created_at,
                    }
                )
        elif event_type == "agent_graph.completed":
            agent_id = str(payload.get("agent_id") or "").strip()
            current = agents.get(agent_id)
            if current is not None:
                agents[agent_id] = current.model_copy(
                    update={
                        "status": "completed" if payload.get("success", True) else "failed",
                        "updated_at": event.created_at,
                        "metadata": {
                            **current.metadata,
                            "completion_summary": str(payload.get("result_summary") or "")[:2000],
                            "findings": list(payload.get("findings") or ())[:32],
                            "recommendations": list(payload.get("final_recommendations") or ())[:16],
                        },
                    }
                )
            parent_id = current.parent_id if current is not None else None
            if parent_id:
                message = _message_from_payload(
                    {
                        **payload,
                        "message_id": str(payload.get("message_id") or "") or new_message_id(),
                        "target_agent_id": parent_id,
                        "from_agent_id": agent_id,
                        "message_type": "completion",
                        "content": str(payload.get("result_summary") or "")[:4000],
                    },
                    engagement_id,
                    event.created_at,
                )
                if message is not None:
                    messages[message.message_id] = message
                    parent = agents.get(parent_id)
                    if parent is not None:
                        agents[parent_id] = parent.model_copy(
                            update={
                                "pending_message_count": parent.pending_message_count + 1,
                                "message_count": parent.message_count + 1,
                                "updated_at": event.created_at,
                            }
                        )
                    if current is not None:
                        agents[agent_id] = agents[agent_id].model_copy(
                            update={
                                "message_count": agents[agent_id].message_count + 1,
                                "updated_at": event.created_at,
                            }
                        )
        elif event_type == "agent_graph.message_consumed":
            message_id = str(payload.get("message_id") or "").strip()
            message = messages.get(message_id)
            if message is None:
                continue
            messages[message_id] = message.model_copy(
                update={"consumed_at": event.created_at}
            )
            target = agents.get(message.target_agent_id)
            if target is not None:
                agents[message.target_agent_id] = target.model_copy(
                    update={
                        "pending_message_count": max(0, target.pending_message_count - 1),
                        "updated_at": event.created_at,
                    }
                )
        elif event_type == "agent_graph.stopped":
            agent_id = str(payload.get("agent_id") or "").strip()
            cascade = bool(payload.get("cascade", True))
            stopped_ids = _subtree_ids(agents, agent_id) if cascade else [agent_id]
            for stopped_id in stopped_ids:
                current = agents.get(stopped_id)
                if current is None:
                    continue
                agents[stopped_id] = current.model_copy(
                    update={
                        "status": "stopped",
                        "updated_at": event.created_at,
                        "metadata": {
                            **current.metadata,
                            "stop_reason": str(payload.get("reason") or ""),
                        },
                    }
                )
    ordered = tuple(
        sorted(
            agents.values(),
            key=lambda item: (item.parent_id is not None, item.created_at, item.agent_id),
        )
    )
    roots = tuple(item.agent_id for item in ordered if not item.parent_id)
    status_counts: dict[str, int] = {}
    for item in ordered:
        status_counts[item.status] = status_counts.get(item.status, 0) + 1
    summary = {"total": len(ordered), **status_counts}
    return AgentGraphSnapshot(
        engagement_id=engagement_id,
        generated_at=datetime.now(timezone.utc),
        agents=ordered,
        messages=tuple(sorted(messages.values(), key=lambda item: item.delivered_at)),
        roots=roots,
        summary=summary,
    )


def _message_from_payload(
    payload: dict[str, Any],
    engagement_id: str,
    delivered_at: datetime,
) -> AgentGraphMessage | None:
    message_id = str(payload.get("message_id") or "").strip() or new_message_id()
    target_agent_id = str(payload.get("target_agent_id") or payload.get("agent_id") or "").strip()
    from_agent_id = str(payload.get("from_agent_id") or payload.get("from") or "").strip()
    content = str(payload.get("content") or payload.get("message") or payload.get("result_summary") or "")
    if not target_agent_id or not content:
        return None
    return AgentGraphMessage(
        message_id=message_id,
        engagement_id=engagement_id,
        target_agent_id=target_agent_id,
        from_agent_id=from_agent_id or "system",
        message_type=(
            "completion"
            if payload.get("message_type") in {"completion", "report"}
            else str(payload.get("message_type") or "information")
        ),
        priority=str(payload.get("priority") or "normal"),
        content=content,
        delivered_at=delivered_at,
    )


def _subtree_ids(agents: dict[str, AgentGraphAgent], agent_id: str) -> list[str]:
    order: list[str] = []
    queue = [agent_id]
    while queue:
        current = queue.pop()
        if current in agents:
            order.append(current)
        queue.extend(
            child.agent_id
            for child in agents.values()
            if child.parent_id == current
        )
    return order


def render_graph_text(
    snapshot: AgentGraphSnapshot,
    *,
    current_agent_id: str = "",
) -> str:
    """Render the Agent tree as indented plain text for LLM consumption."""

    agents_by_id = {agent.agent_id: agent for agent in snapshot.agents}
    lines: list[str] = []
    visited: set[str] = set()

    def render(agent_id: str, depth: int) -> None:
        if agent_id in visited:
            return
        visited.add(agent_id)
        agent = agents_by_id.get(agent_id)
        if agent is None:
            return
        marker = " -> you" if agent_id == current_agent_id else ""
        pending = f" pending={agent.pending_message_count}" if agent.pending_message_count else ""
        lines.append(
            f"{'  ' * depth}- {agent.name} ({agent.agent_id}) "
            f"[{agent.status}]{marker}{pending}"
        )
        for child in snapshot.agents:
            if child.parent_id == agent_id:
                render(child.agent_id, depth + 1)

    for root in snapshot.roots:
        render(root, 0)
    for agent in snapshot.agents:
        render(agent.agent_id, 0)
    if not lines:
        lines.append("(no agents)")
    return json.dumps(
        {
            "graph_structure": "\n".join(lines),
            "summary": snapshot.summary,
        },
        ensure_ascii=False,
        default=str,
    )


def agent_has_pending_messages(snapshot: AgentGraphSnapshot, agent_id: str) -> bool:
    agent = next((item for item in snapshot.agents if item.agent_id == agent_id), None)
    return bool(agent is not None and agent.pending_message_count > 0)


def active_agent_ids(snapshot: AgentGraphSnapshot) -> tuple[str, ...]:
    return tuple(
        agent.agent_id
        for agent in snapshot.agents
        if agent.status in _ACTIVE_STATUSES
    )
