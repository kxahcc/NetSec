"""Optional module-level subagent parallel orchestration (C-2d / C-6c).

Pure functions only.  ``partition_channels`` groups unresolved workspace
channels by category; ``build_subagent_spawn_plan`` turns those groups into a
deterministic spawn plan; ``merge_subagent_results`` folds subagent events back
through the same event-sourced write path.  No runtime/thread creation happens
here: the runtime dispatches the spawn plan through the existing ``agent_spawn``
route and worker daemon, which already schedule subagents in parallel.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Mapping, Sequence

from .workspace_state import WorkspaceState, apply_event


@dataclass(frozen=True)
class SubagentSpawnSpec:
    """Deterministic spawn-plan entry for one unresolved module group."""

    category: str
    channel_ids: tuple[str, ...]
    profile: str = ""
    task: str = ""
    agent_role: str = "subagent"
    worker_kind: str = "subagent"
    skills: tuple[str, ...] = ()
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_spawn_request(
        self,
        *,
        parent_agent_id: str,
        scope_snapshot_id: str,
        risk_mode: str,
        actor_id: str,
        spawn_reason: str = "",
        parent_context: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Render the spec as an ``/agents`` spawn payload.

        The payload shape matches the existing model-driven ``agent_spawn``
        tool so the runtime can dispatch it through the same route and worker
        daemon; no second executor is introduced.
        """
        return {
            "name": f"{self.category}-validator",
            "task": self.task,
            "profile": self.profile,
            "skills": list(self.skills),
            "parent_agent_id": parent_agent_id,
            "agent_role": self.agent_role,
            "worker_kind": self.worker_kind,
            "priority": 55,
            "scope_snapshot_id": scope_snapshot_id,
            "risk_mode": risk_mode,
            "inherit_context": False,
            "actor_id": actor_id,
            "metadata": {
                "spawned_by": parent_agent_id,
                "spawn_reason": spawn_reason,
                "parent_context": dict(parent_context or {}),
                **self.metadata,
            },
        }


@dataclass(frozen=True)
class SubagentFanoutPolicy:
    """Runtime policy controlling deterministic coverage fan-out."""

    enabled: bool = False
    min_channels: int = 2
    max_groups: int = 4

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any] | None) -> "SubagentFanoutPolicy":
        source = dict(value or {})
        return cls(
            enabled=bool(source.get("enabled", False)),
            min_channels=max(1, int(source.get("min_channels") or 2)),
            max_groups=max(1, int(source.get("max_groups") or 4)),
        )


def should_fan_out(
    state: WorkspaceState,
    *,
    policy: SubagentFanoutPolicy,
) -> bool:
    """Return whether deterministic coverage fan-out should run.

    Fan-out is gated behind the policy flag and only triggers when enough
    channels remain unadjudicated. It is a coverage accelerator, not a second
    execution path; the caller still dispatches through the old spawn route.
    """
    if not policy.enabled:
        return False
    if policy.min_channels < 1:
        return False
    unresolved = [
        channel
        for channel in state.channels.values()
        if channel.status not in {"confirmed", "refuted", "degraded"}
    ]
    return len(unresolved) >= policy.min_channels


def build_subagent_fanout_requests(
    engagement_id: str,
    events: Sequence[Mapping[str, Any]],
    *,
    policy: SubagentFanoutPolicy,
    profile_resolver: Callable[[str], str] | None = None,
    parent_agent_id: str = "",
    scope_snapshot_id: str = "",
    risk_mode: str = "",
    actor_id: str = "",
) -> tuple[dict[str, Any], ...]:
    """Project workspace state and build ready-to-POST fan-out requests.

    This is the control-plane-side dispatch contract: it turns an event stream
    into ``/agents`` spawn payloads when ``policy`` gates fan-out on. It performs
    no HTTP and no thread creation; the runtime posts each payload through the
    existing agent_spawn route.
    """
    from .workspace_state_engine import build_workspace_state_from_events  # noqa: PLC0415

    state = build_workspace_state_from_events(engagement_id, events)
    if not should_fan_out(state, policy=policy):
        return ()
    groups = partition_channels(state, max_groups=policy.max_groups)
    plan = build_subagent_spawn_plan(groups, profile_resolver=profile_resolver)
    return tuple(
        spec.to_spawn_request(
            parent_agent_id=parent_agent_id,
            scope_snapshot_id=scope_snapshot_id,
            risk_mode=risk_mode,
            actor_id=actor_id,
            spawn_reason="coverage_fanout",
        )
        for spec in plan
    )


def partition_channels(
    state: WorkspaceState,
    *,
    max_groups: int = 4,
) -> tuple[tuple[str, tuple[str, ...]], ...]:
    groups: dict[str, list[str]] = {}
    for channel in state.channels.values():
        if channel.status in {"confirmed", "refuted", "degraded"}:
            continue
        category = channel.category or "other"
        groups.setdefault(category, []).append(channel.channel_id)
    ordered = sorted(groups.items(), key=lambda item: -len(item[1]))
    if max_groups and len(ordered) > max_groups:
        ordered = ordered[:max_groups]
    return tuple((category, tuple(ids)) for category, ids in ordered)


def build_subagent_spawn_plan(
    groups: Sequence[tuple[str, tuple[str, ...]]],
    *,
    profile_resolver: Callable[[str], str] | None = None,
    task_template: str = "Validate and adjudicate unresolved {category} channels.",
) -> tuple[SubagentSpawnSpec, ...]:
    """Build a deterministic spawn plan without executing anything.

    The runtime dispatches each spec through the existing ``agent_spawn`` route
    so the worker daemon schedules them in parallel; this module never creates
    threads or a second executor.
    """
    specs: list[SubagentSpawnSpec] = []
    for category, channel_ids in groups:
        category = category or "other"
        profile = profile_resolver(category) if profile_resolver else ""
        specs.append(
            SubagentSpawnSpec(
                category=category,
                channel_ids=tuple(channel_ids),
                profile=profile,
                task=task_template.format(category=category),
                metadata={"subagent_parallel_group": category},
            )
        )
    return tuple(specs)


def merge_subagent_results(
    state: WorkspaceState,
    results: Sequence[Mapping[str, Any]],
) -> WorkspaceState:
    """Fold subagent results back through the same event-sourced write path.

    This does not add a runner: each result is applied via ``apply_event`` so
    channel/finding/evidence updates use the same transition rules and the same
    ``WorkspaceState.journal`` as the single-state-machine projection. Results
    that are not well-formed events are ignored; illegal transitions are
    rejected by ``apply_event`` instead of being written to the journal.
    """
    merged = state
    for result in results:
        if not isinstance(result, Mapping):
            continue
        event_type = str(result.get("event_type") or "")
        payload = result.get("payload")
        if not event_type or not isinstance(payload, dict):
            continue
        merged = apply_event(merged, {"event_type": event_type, "payload": payload})
    return merged
