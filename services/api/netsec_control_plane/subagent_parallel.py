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

from .class_vocabulary import class_alias
from .workspace_state import WorkspaceState, apply_event


_TERMINAL_STATUSES = frozenset({"confirmed", "refuted", "degraded"})

def _fanout_channel_key(category: str, channel_id: str) -> str:
    return f"{category}:{channel_id}"

# Categories that benefit from a specialized parallel validator.  Info/recon
# classes (info_disclosure, autoindex, security_misconfiguration, setup_unauth,
# content_discovery) are usually confirmed by observation and do not need a
# parallel fan-out, so they are intentionally excluded.
FANOUT_WORTHY_CATEGORIES = frozenset({
    "sqli",
    "xss",
    "command_injection",
    "upload",
    "file_upload",
    "path_traversal",
    "lfi",
    "file_inclusion",
    "csrf",
    "brute_force",
    "weak_session",
    "captcha",
    "ssrf",
    "open_redirect",
    "csp",
    "javascript",
    "access_control",
})


FANOUT_VALIDATION_NODES = frozenset({
    "l3_safe_validation",
    "command_primitive_verification",
    "l4_control_validation",
    "l5_impact_validation",
})


def is_fanout_worthy_category(category: str) -> bool:
    value = str(category or "").strip().lower().replace("-", "_").replace(" ", "_")
    return value in FANOUT_WORTHY_CATEGORIES


def dispatched_fanout_categories(events: Sequence[Mapping[str, Any]]) -> frozenset[str]:
    """Return categories already fanned-out in this run (dedupe guard)."""
    dispatched: set[str] = set()
    for event in events:
        payload = event.get("payload") if isinstance(event, Mapping) else None
        if not isinstance(payload, dict):
            continue
        metadata = payload.get("metadata") if isinstance(payload.get("metadata"), dict) else {}
        if str(metadata.get("spawn_reason") or "") == "coverage_fanout":
            group = str(metadata.get("subagent_parallel_group") or "").strip()
            if group:
                dispatched.add(group)
    return frozenset(dispatched)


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
    channel_details: Mapping[str, Any] = field(default_factory=dict)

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
        parent_context_payload = dict(parent_context or {})
        if self.channel_details:
            parent_context_payload["assigned_channel"] = dict(self.channel_details)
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
                "parent_context": parent_context_payload,
                **self.metadata,
                **(
                    {"subagent_channel_details": dict(self.channel_details)}
                    if self.channel_details
                    else {}
                ),
            },
        }


@dataclass(frozen=True)
class SubagentFanoutPolicy:
    """Runtime tuning for the always-on deterministic coverage fan-out."""

    min_channels: int = 2
    max_groups: int = 4

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any] | None) -> "SubagentFanoutPolicy":
        source = dict(value or {})

        def _bound(key: str, default: int, *, allow_zero: bool) -> int:
            raw = source.get(key)
            if raw is None or raw == "":
                return default
            try:
                parsed = int(raw)
            except (TypeError, ValueError):
                return default
            return max(0, parsed) if allow_zero else max(1, parsed)

        # ``min_channels=0`` is the documented "do not fan out" switch that
        # ``should_fan_out`` checks for.  Coercing it to the default with
        # ``int(raw or 2)`` made that switch unreachable: the fan-out could not be
        # turned off through configuration at all.
        return cls(
            min_channels=_bound("min_channels", 2, allow_zero=True),
            max_groups=_bound("max_groups", 4, allow_zero=False),
        )


def should_fan_out(
    state: WorkspaceState,
    *,
    policy: SubagentFanoutPolicy,
    dispatched_categories: frozenset[str] = frozenset(),
) -> bool:
    """Return whether deterministic coverage fan-out should run.

    Fan-out is a passive coverage accelerator: it only triggers when enough
    attack channels remain unadjudicated and not already fanned-out. It is not
    a second execution path; the caller still dispatches through the old spawn
    route.
    """
    if policy.min_channels < 1:
        return False
    unresolved = [
        channel
        for channel in state.channels.values()
        if channel.status not in _TERMINAL_STATUSES
        and is_fanout_worthy_category(channel.category or "")
        and _fanout_channel_key(channel.category or "", channel.channel_id) not in dispatched_categories
        and (channel.category or "") not in dispatched_categories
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
    into ``/agents`` spawn payloads when coverage invariants trigger. It
    performs no HTTP and no thread creation; the runtime posts each payload
    through the existing agent_spawn route.
    """
    from .workspace_state_engine import build_workspace_state_from_events  # noqa: PLC0415

    state = build_workspace_state_from_events(engagement_id, events)
    dispatched_categories = dispatched_fanout_categories(events)
    if not should_fan_out(state, policy=policy, dispatched_categories=dispatched_categories):
        return ()
    groups = partition_channels(state, max_groups=policy.max_groups, dispatched_categories=dispatched_categories)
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


def build_subagent_fanout_requests_from_channels(
    channels: Sequence[Mapping[str, Any]],
    *,
    policy: SubagentFanoutPolicy,
    profile_resolver: Callable[[str], str] | None = None,
    dispatched_categories: frozenset[str] = frozenset(),
    allowed_categories: frozenset[str] | None = None,
    parent_agent_id: str = "",
    scope_snapshot_id: str = "",
    risk_mode: str = "",
    actor_id: str = "",
) -> tuple[dict[str, Any], ...]:
    """Build fan-out requests from host-stage attack-channel dicts.

    This is the control-plane entry point that uses the same channel source as
    the validation nodes (``_host_stage_attack_channels``), so lab-module
    channels seeded in state (not the event stream) are still fanned out.
    """
    groups = partition_channel_dicts(
        channels,
        max_groups=policy.max_groups,
        dispatched_categories=dispatched_categories,
        allowed_categories=allowed_categories,
    )
    if sum(len(ids) for _, ids in groups) < policy.min_channels:
        return ()
    channel_details: dict[str, Mapping[str, Any]] = {}
    for channel in channels:
        if not isinstance(channel, Mapping):
            continue
        channel_id = str(
            channel.get("finding_id") or channel.get("channel_id") or channel.get("id") or ""
        ).strip()
        if channel_id:
            channel_details[channel_id] = channel
    plan = build_subagent_spawn_plan(
        groups,
        profile_resolver=profile_resolver,
        channel_details=channel_details,
    )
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
    dispatched_categories: frozenset[str] = frozenset(),
) -> tuple[tuple[str, tuple[str, ...]], ...]:
    groups: dict[str, list[str]] = {}
    for channel in state.channels.values():
        if channel.status in _TERMINAL_STATUSES:
            continue
        category = channel.category or "other"
        if not is_fanout_worthy_category(category):
            continue
        if category in dispatched_categories:
            continue
        groups.setdefault(category, []).append(channel.channel_id)
    ordered = sorted(groups.items(), key=lambda item: -len(item[1]))
    if max_groups and len(ordered) > max_groups:
        ordered = ordered[:max_groups]
    return tuple((category, tuple(ids)) for category, ids in ordered)


def partition_channel_dicts(
    channels: Sequence[Mapping[str, Any]],
    *,
    max_groups: int = 4,
    dispatched_categories: frozenset[str] = frozenset(),
    allowed_categories: frozenset[str] | None = None,
) -> tuple[tuple[str, tuple[str, ...]], ...]:
    """Partition attack-channel dicts from the host-stage channel source.

    Each returned group is a single channel so one subagent owns one verdict,
    instead of a broad category group that exhausts its tool budget.
    """
    rows: list[tuple[str, str]] = []
    for channel in channels:
        if not isinstance(channel, Mapping):
            continue
        category = str(channel.get("category") or "").strip()
        if allowed_categories is not None and class_alias(category) not in allowed_categories:
            continue
        if not is_fanout_worthy_category(category):
            continue
        channel_id = str(
            channel.get("finding_id") or channel.get("channel_id") or channel.get("id") or ""
        ).strip()
        if not channel_id:
            continue
        key = _fanout_channel_key(category, channel_id)
        if key in dispatched_categories or category in dispatched_categories:
            continue
        rows.append((category, channel_id))
    ordered = sorted(rows, key=lambda item: item[1])
    if max_groups and len(ordered) > max_groups:
        ordered = ordered[:max_groups]
    return tuple((category, (channel_id,)) for category, channel_id in ordered)


def build_subagent_spawn_plan(
    groups: Sequence[tuple[str, tuple[str, ...]]],
    *,
    profile_resolver: Callable[[str], str] | None = None,
    channel_details: Mapping[str, Mapping[str, Any]] | None = None,
    task_template: str = (
        "Validate and adjudicate unresolved {category} channel {channel_id}.\n\n"
        "Efficiency and honesty contract:\n"
        "1. Emit every non-destructive probe you can decide now as ONE parallel "
        "batch of tool calls per turn (3-6 calls), instead of one probe per turn.\n"
        "2. Stateful channels need their whole chain before any verdict: log in / "
        "capture the CSRF token and session cookie, upload then read the artifact "
        "back, write then re-read a stored value. A single 404, 302, empty body or "
        "timeout is NOT a refutation.\n"
        "3. Finish with the required output contract for THIS channel: "
        "confirmed / refuted / unresolved, with exact URL/param/method, evidence "
        "refs and a calibrated evidence level. Reserve refuted for evidence that "
        "disproves the channel; when your probe budget runs out before the channel "
        "is settled, return unresolved and record the alternatives you attempted.\n"
        "The platform enforces this task's token and wall-clock budget, so spend "
        "your turns on the probes that can still change the verdict."
    ),
) -> tuple[SubagentSpawnSpec, ...]:
    """Build a deterministic spawn plan without executing anything.

    Each spec is scoped to exactly one channel so one subagent owns one verdict
    and the per-subagent tool budget is not consumed by several different
    channels in the same category.
    """
    specs: list[SubagentSpawnSpec] = []
    details = dict(channel_details or {})
    for category, channel_ids in groups:
        category = category or "other"
        profile = profile_resolver(category) if profile_resolver else ""
        for channel_id in channel_ids:
            if not channel_id:
                continue
            key = _fanout_channel_key(category, channel_id)
            specs.append(
                SubagentSpawnSpec(
                    category=category,
                    channel_ids=(channel_id,),
                    profile=profile,
                    task=task_template.format(category=category, channel_id=channel_id),
                    metadata={
                        "subagent_parallel_group": key,
                        "subagent_parallel_category": category,
                        "subagent_parallel_channel_id": channel_id,
                    },
                    channel_details=details.get(channel_id, {}),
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
